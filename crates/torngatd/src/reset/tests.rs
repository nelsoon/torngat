#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{
    MemberAction, MemberInstruction, MemberKind, MemberLeader, MemberState, NodePhase,
};
use torngat_controller::membership;
use torngat_members::NewMember;
use torngat_peer::Wired;
use torngat_pki::{Ca, KeyStorage, NodeIdentity};
use torngat_store::{ClusterUid, Key, Node, NodeId, Precondition, Store, StoreError};

use super::*;
use crate::NodeConfig;
use crate::member::{Issuer, MemberConfig};
use crate::member_key::MemberKey;

fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

/// The confirmation a reset of a node that is not a controller never asks.
fn unasked() -> Res<zeroize::Zeroizing<String>> {
    panic!("a reset that is not a controller's asks for no confirmation")
}

fn uid(b: u8) -> ClusterUid {
    ClusterUid::from_bytes([b; 16])
}

fn node(member: Option<MemberConfig>, role: Role) -> NodeConfig {
    NodeConfig {
        role,
        name: name("s2"),
        controller: Some("192.0.2.1:7443".into()),
        key: crate::node_key::KeyConfig::File,
        member,
        cleared_member: None,
    }
}

fn section(id: NodeId, kind: MemberKind) -> MemberConfig {
    MemberConfig {
        version: member::VERSION,
        id,
        cluster: uid(1).to_string(),
        kind,
        address: Some("192.0.2.2:7445".parse().unwrap()),
        bootstrap: None,
    }
}

/// Every file under `dir`, with its content, but `node.json`.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.extend([p]);
            } else if p != dir.join("node.json") {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// A node's state directory as a standby controller has it: `node.json` with `cfg`, its identity
/// and key, an instance's runtime state, a storage pool's files, and its store and member
/// directories.
fn standby_state(dir: &Path, cfg: &NodeConfig) {
    member::write_section(dir, cfg, cfg.member.clone()).unwrap();
    for (f, content) in [
        ("identity/node.key", "key"),
        ("identity/node.pem", "certificate"),
        ("identity/ca.pem", "ca"),
        ("instances/i1/state.json", "{}"),
        ("pools/data/v1.img", "volume"),
        ("store/cluster", "torngat-cluster 1 x\n"),
        ("store/sm/data", "rows"),
        ("member/peer.pem", "peer"),
    ] {
        let p = dir.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }
}

/// A reset removes the member section of `node.json` and the store and member directories, and
/// nothing else: the node's identity and key, its instances' state and its storage are kept byte
/// for byte, and `node.json` keeps everything but its member section.
#[test]
fn a_reset_removes_the_section_and_the_member_directories_only() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(Some(section(2, MemberKind::NonVoting)), Role::Agent);
    standby_state(d, &cfg);
    let before = files(d);
    let r = reset(d, None, unasked).unwrap();
    assert_eq!(
        r.section,
        Some((2, uid(1).to_string(), MemberKind::NonVoting))
    );
    assert_eq!(r.wiped, member::member_dirs(d).to_vec());
    // Its section gone, the mark of the membership it held there.
    let after = crate::node_config(d).unwrap();
    let marked = NodeConfig {
        cleared_member: Some(member::Cleared::of(&section(2, MemberKind::NonVoting))),
        ..node(None, Role::Agent)
    };
    assert_eq!(
        serde_json::to_value(&after).unwrap(),
        serde_json::to_value(marked).unwrap()
    );
    let kept: BTreeMap<_, _> = before
        .into_iter()
        .filter(|(p, _)| !member::member_dirs(d).iter().any(|m| p.starts_with(m)))
        .collect();
    assert!(files(d) == kept, "every other file kept byte for byte");
    assert!(!d.join("store").exists() && !d.join("member").exists());
    // Done: nothing is left to reset.
    let e = reset(d, None, unasked).unwrap_err().to_string();
    assert!(e.contains("nothing to reset"), "{e}");
}

/// What a crash between a leave's two steps leaves (directories without a section) is reset; a
/// node with neither is refused, saying there is nothing to reset, with nothing changed.
#[test]
fn a_reset_clears_leftovers_and_refuses_when_there_is_nothing() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(None, Role::Agent);
    member::write_section(d, &cfg, None).unwrap();
    std::fs::create_dir_all(d.join("store")).unwrap();
    let r = reset(d, None, unasked).unwrap();
    assert_eq!((r.section, r.wiped), (None, vec![d.join("store")]));
    let json = std::fs::read(d.join("node.json")).unwrap();
    let e = reset(d, None, unasked).unwrap_err().to_string();
    assert!(e.contains("nothing to reset"), "{e}");
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
}

/// #144 S2-6f: image uploads an earlier release left in the controller program's directory, alone
/// there, are something to reset, and the reset removes them and says so.
#[test]
fn a_reset_clears_the_uploads_of_an_earlier_release() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let uploads = member::old_uploads(d);
    member::write_section(d, &node(None, Role::Agent), None).unwrap();
    std::fs::create_dir_all(uploads.join("0b")).unwrap();
    let r = reset(d, None, unasked).unwrap();
    assert_eq!((r.section, r.wiped), (None, vec![uploads.clone()]));
    assert!(!uploads.exists());
    let e = reset(d, None, unasked).unwrap_err().to_string();
    assert!(e.contains("nothing to reset"), "{e}");
}

/// A node whose role is the controller's (its store is the cluster's) is reset only once the
/// operator confirmed, and the first controller (no controller address in its `node.json`) only
/// with `--controller`: without it, or without the confirmation, nothing is changed.
#[test]
fn a_reset_is_refused_on_a_controller() {
    let cfg = NodeConfig {
        controller: None,
        ..node(Some(section(1, MemberKind::Controller)), Role::Controller)
    };
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    standby_state(d, &cfg);
    let (json, before) = (std::fs::read(d.join("node.json")).unwrap(), files(d));
    let e = reset(d, None, unasked).unwrap_err().to_string();
    assert!(e.contains("is a controller"), "{e}");
    assert!(e.contains("--controller"), "{e}");
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
    assert!(files(d) == before, "nothing changed");
    for answer in ["", "no", "YES please"] {
        let e = reset(d, Some("192.0.2.1:7443"), || {
            Ok(zeroize::Zeroizing::new(answer.to_owned()))
        })
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("is a controller") && e.contains("not confirmed"),
            "{e}"
        );
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
        assert!(files(d) == before, "{answer:?}: nothing changed");
    }
    // A controller address that is not host:port is refused before anything is asked.
    let e = reset(d, Some("192.0.2.1"), unasked)
        .unwrap_err()
        .to_string();
    assert!(e.contains("host:port"), "{e}");
}

/// A former controller, confirmed, is made a plain node: `node.json` gets the role of an agent,
/// the controller address given (the first controller) or the one it had (a former voter), no
/// member section and the mark of the membership cleared; its store, member directory, `pki/`,
/// platform key and both admin token files are gone; everything else stays byte for byte, the
/// copies a restore set aside included, which it lists.
#[test]
fn a_reset_of_a_controller_makes_it_a_plain_node() {
    let extra = [
        "pki/ca.pem",
        "pki/ca.key",
        "pki/api.key",
        "keys/platform.key",
        "keys/projects/p1",
        "admin-token",
        "admin-token.new",
        "replaced/11111111111111111111111111111111-20270101T000005Z/store/sm/data",
    ];
    for (had, given, dials) in [
        (None, Some("192.0.2.7:7443"), "192.0.2.7:7443"),
        (Some("192.0.2.1:7443"), None, "192.0.2.1:7443"),
    ] {
        let cfg = NodeConfig {
            controller: had.map(Into::into),
            ..node(Some(section(4, MemberKind::Controller)), Role::Controller)
        };
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        standby_state(d, &cfg);
        for f in extra {
            let p = d.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "secret").unwrap();
        }
        let before = files(d);
        let r = reset(d, given, || Ok(zeroize::Zeroizing::new("yes\n".to_owned()))).unwrap();
        assert_eq!(
            r.section,
            Some((4, uid(1).to_string(), MemberKind::Controller))
        );
        assert_eq!(r.dials.as_deref(), Some(dials));
        assert_eq!(
            r.replaced,
            vec![d.join("replaced/11111111111111111111111111111111-20270101T000005Z")]
        );
        let after = crate::node_config(d).unwrap();
        assert_eq!(
            (
                after.role,
                after.controller.as_deref(),
                after.member.is_none()
            ),
            (Role::Agent, Some(dials), true)
        );
        assert_eq!(
            after.cleared_member,
            Some(member::Cleared::of(&section(4, MemberKind::Controller)))
        );
        // `run` reads it as a plain node's.
        assert!(member::of(&after).unwrap().is_none());
        let gone = [
            "store",
            "member",
            "pki",
            "keys/platform.key",
            "admin-token",
            "admin-token.new",
        ];
        for g in gone {
            assert!(!d.join(g).exists(), "{g}");
        }
        let kept: BTreeMap<_, _> = before
            .into_iter()
            .filter(|(p, _)| !gone.iter().any(|g| p.starts_with(d.join(g))))
            .collect();
        assert!(files(d) == kept, "every other file kept byte for byte");
        assert!(d.join("keys/projects/p1").exists() && d.join("replaced").exists());
    }
}

/// The admin token files are removed whenever they exist, whatever the node's role, and their
/// presence alone is something to reset: a reset of a former controller cut after it wrote
/// `node.json` (an agent's role now), before or after its wipe, then run again, leaves no token
/// behind; so does a reset of a plain node holding a stray token and nothing else. Every other
/// file is kept byte for byte.
#[test]
fn a_reset_removes_the_admin_token_files_whatever_the_role() {
    let tokens = ["admin-token", "admin-token.new"];
    // (cut before the wipe, a section left): the state of a reset cut there; then a plain node.
    for (wiped, cleared) in [(false, true), (true, true), (true, false)] {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let cfg = NodeConfig {
            cleared_member: cleared
                .then(|| member::Cleared::of(&section(4, MemberKind::Controller))),
            ..node(None, Role::Agent)
        };
        standby_state(d, &cfg);
        if wiped {
            member::wipe(d).unwrap();
        }
        for f in tokens {
            std::fs::write(d.join(f), "t".repeat(40)).unwrap();
        }
        let (json, before) = (std::fs::read(d.join("node.json")).unwrap(), files(d));
        let r = reset(d, None, unasked).unwrap();
        for f in tokens {
            assert!(!d.join(f).exists(), "{wiped} {cleared}: {f}");
            assert!(r.wiped.contains(&d.join(f)), "{f}: {:?}", r.wiped);
        }
        assert_eq!(r.dials, None);
        assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
        let kept: BTreeMap<_, _> = before
            .into_iter()
            .filter(|(p, _)| {
                !tokens.iter().any(|t| p == &d.join(t))
                    && !member::member_dirs(d).iter().any(|m| p.starts_with(m))
            })
            .collect();
        assert!(files(d) == kept, "every other file kept byte for byte");
        let e = reset(d, None, unasked).unwrap_err().to_string();
        assert!(e.contains("nothing to reset"), "{e}");
    }
}

/// `member reset --replaced` deletes the copies a restore set aside, after its confirmation, and
/// nothing else; without the confirmation, or while `torngatd` runs, nothing is deleted; with
/// none, it says there is nothing to delete.
#[test]
fn a_reset_of_the_replaced_copies_deletes_them_only() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(Some(section(2, MemberKind::NonVoting)), Role::Agent);
    standby_state(d, &cfg);
    for f in ["replaced/a-1/store/sm/data", "replaced/b-2/section.json"] {
        let p = d.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "old").unwrap();
    }
    let (json, before) = (std::fs::read(d.join("node.json")).unwrap(), files(d));
    let e = reset_replaced(d, || Ok(zeroize::Zeroizing::new("no".into())))
        .unwrap_err()
        .to_string();
    assert!(e.contains("not confirmed"), "{e}");
    assert!(files(d) == before, "nothing deleted");
    let running = crate::hold_state(d).unwrap();
    let e = reset_replaced(d, unasked).unwrap_err().to_string();
    assert!(e.contains("torngatd is running"), "{e}");
    drop(running);
    let gone = reset_replaced(d, || Ok(zeroize::Zeroizing::new("yes".into()))).unwrap();
    assert_eq!(gone, vec![d.join("replaced/a-1"), d.join("replaced/b-2")]);
    assert!(!d.join("replaced").exists());
    let kept: BTreeMap<_, _> = before
        .into_iter()
        .filter(|(p, _)| !p.starts_with(d.join("replaced")))
        .collect();
    assert!(files(d) == kept, "everything else kept byte for byte");
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
    let e = reset_replaced(d, unasked).unwrap_err().to_string();
    assert!(e.contains("nothing to delete"), "{e}");
}

/// A `replaced` that is a symlink is refused, and what it points at is left alone.
#[test]
fn a_reset_of_the_replaced_copies_refuses_a_symlink() {
    let data = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(Some(section(2, MemberKind::NonVoting)), Role::Agent);
    standby_state(d, &cfg);
    std::fs::create_dir(other.path().join("a-1")).unwrap();
    std::os::unix::fs::symlink(other.path(), d.join("replaced")).unwrap();
    let r = reset_replaced(d, || Ok(zeroize::Zeroizing::new("yes".into())));
    assert!(other.path().join("a-1").exists(), "nothing deleted: {r:?}");
    let e = r.unwrap_err().to_string();
    assert!(e.contains("is a symlink"), "{e}");
}

/// The first controller's reset prompt (no controller address in its `node.json`) says that every
/// node dials it; another controller's does not.
#[test]
fn the_reset_prompt_of_the_first_controller_says_that_every_node_dials_it() {
    use crate::offline::node_half::reset_prompt;
    let other = node(Some(section(2, MemberKind::Controller)), Role::Controller);
    let first = NodeConfig {
        controller: None,
        ..other.clone()
    };
    let first = reset_prompt("member 1", "192.0.2.1:7443", &first);
    assert!(first.contains("every node dials"), "{first}");
    let other = reset_prompt("member 2", "192.0.2.1:7443", &other);
    assert!(!other.contains("every node dials"), "{other}");
}

/// A controller member that does not vote (a node that is not the first controller, its section
/// a controller's) is reset as a standby is, and the keys it was given go with its copy: the
/// member section, the store, the member directory, `pki/` and `keys/platform.key`; its identity
/// and everything else stay byte for byte. The first controller holding the same files is refused
/// without `--controller` (`a_reset_is_refused_on_a_controller`).
#[test]
fn a_reset_clears_a_controller_member_and_the_keys_it_was_given() {
    let keys = ["pki/ca.pem", "pki/ca.key", "keys/platform.key"];
    let with_keys = |d: &Path, cfg: &NodeConfig| {
        standby_state(d, cfg);
        for k in keys {
            let p = d.join(k);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "key").unwrap();
        }
    };
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    with_keys(
        d,
        &NodeConfig {
            controller: None,
            ..node(Some(section(1, MemberKind::Controller)), Role::Controller)
        },
    );
    let (json, before) = (std::fs::read(d.join("node.json")).unwrap(), files(d));
    let e = reset(d, None, unasked).unwrap_err().to_string();
    assert!(e.contains("is a controller"), "{e}");
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
    assert!(files(d) == before, "nothing changed");

    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(Some(section(2, MemberKind::Controller)), Role::Agent);
    with_keys(d, &cfg);
    let before = files(d);
    let r = reset(d, None, unasked).unwrap();
    assert_eq!(
        r.section,
        Some((2, uid(1).to_string(), MemberKind::Controller))
    );
    assert!(crate::node_config(d).unwrap().member.is_none());
    for gone in ["store", "member", "pki", "keys/platform.key"] {
        assert!(!d.join(gone).exists(), "{gone}");
    }
    let kept: BTreeMap<_, _> = before
        .into_iter()
        .filter(|(p, _)| {
            !["store", "member", "pki", "keys"]
                .iter()
                .any(|g| p.starts_with(d.join(g)))
        })
        .collect();
    assert!(files(d) == kept, "every other file kept byte for byte");
}

/// While `torngatd` runs on the state directory (it holds it), or while a store holds the store
/// directory open, a reset is refused and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_is_refused_while_torngatd_runs_or_the_store_is_open() {
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let cfg = node(Some(section(2, MemberKind::NonVoting)), Role::Agent);
    standby_state(d, &cfg);
    std::fs::remove_dir_all(d.join("store")).unwrap();
    let store = Store::open(
        member::store_dir(d),
        2,
        torngat_store::default_config(),
        torngat_store::nonet::NoNetwork,
    )
    .await
    .unwrap();
    let json = std::fs::read(d.join("node.json")).unwrap();
    let e = reset(d, None, unasked).unwrap_err().to_string();
    assert!(e.contains("is torngatd running"), "{e}");
    // The open store writes its own files: the section and both directories are still there.
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
    assert!(member::member_dirs(d).iter().all(|m| m.exists()));
    store.shutdown().await.unwrap();
    let before = files(d);
    let running = crate::hold_state(d).unwrap();
    let e = reset(d, None, unasked).unwrap_err().to_string();
    assert!(e.contains("torngatd is running"), "{e}");
    assert_eq!(std::fs::read(d.join("node.json")).unwrap(), json);
    assert!(files(d) == before, "nothing changed");
    drop(running);
    reset(d, None, unasked).unwrap();
}

// ---------- on sockets: a leader and a standby on the real peer transport ----------

fn ip(k: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, k))
}

/// A free port on `ip`, kept for this test program until it ends, as `tests/common::free` keeps
/// one: a socket bound there with `SO_REUSEADDR` that does not listen. A port picked and let go
/// could be given to another test (a member's listener, or a dial's source port on the same
/// address), above all while a leader is stopped, and its next bind failed (#139). The member's
/// listener (tokio's `TcpListener::bind`, `SO_REUSEADDR` too) still binds it.
fn address(ip: IpAddr) -> SocketAddr {
    static KEPT: std::sync::Mutex<Vec<tokio::net::TcpSocket>> = std::sync::Mutex::new(Vec::new());
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_reuseaddr(true).unwrap();
    socket.bind(SocketAddr::new(ip, 0)).unwrap();
    let address = socket.local_addr().unwrap();
    KEPT.lock().unwrap().push(socket);
    address
}

/// A member's own peer key (#144 S1-3), and the SHA-256 of its public key (its record's here,
/// and the one pinned for it).
fn member_key() -> (MemberKey, String) {
    let key = MemberKey::generate();
    let spki = key.spki_sha256();
    (key, spki)
}

/// A controller, member `id` of cluster `uid` (1, or a restored controller's new id), on its store
/// in its own directory with its listener at `addr`, and the reconciler's loop running on it as
/// `torngatd run` runs it.
struct Leader {
    id: NodeId,
    node: Name,
    spki: String,
    addr: SocketAddr,
    wired: Arc<Wired>,
    ca: Arc<Ca>,
    uid: ClusterUid,
    key: MemberKey,
    dir: tempfile::TempDir,
    /// Its listener takes a former member's address, as a voter's does ([`Leader::start`]).
    formers: bool,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Leader {
    fn store(&self) -> &Store {
        &self.wired.store
    }

    /// Opens member 1 of `uid` at `addr`, with a log compacted at each snapshot, for `key`.
    async fn open(
        ca: &Arc<Ca>,
        uid: ClusterUid,
        addr: SocketAddr,
        key: &(MemberKey, String),
    ) -> Self {
        Self::open_as(1, ca, uid, addr, key, true).await
    }

    /// [`Leader::open`] as member `id`, its listener a voter's when `formers`.
    async fn open_as(
        id: NodeId,
        ca: &Arc<Ca>,
        uid: ClusterUid,
        addr: SocketAddr,
        key: &(MemberKey, String),
        formers: bool,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        uid.create(&store_dir).unwrap();
        Self::start(id, ca, uid, addr, key, dir, formers).await
    }

    /// Starts member `id`'s store from `dir` and its listener at `addr` (bound again while the one
    /// it had stopped is releasing it), which renews its members' peer certificates and issues
    /// their API certificates with the CA as `torngatd run`'s does on a voter. With `formers`, it is
    /// the voter's listener `torngatd run` serves: a member that connects again only after its
    /// removal is refused there as removed (its leave guard's evidence), not closed before TLS.
    async fn start(
        id: NodeId,
        ca: &Arc<Ca>,
        uid: ClusterUid,
        addr: SocketAddr,
        (key, spki): &(MemberKey, String),
        dir: tempfile::TempDir,
        formers: bool,
    ) -> Self {
        let node = name("c1");
        let issuer = Issuer::Ca(ca.clone(), node.clone());
        let (cert, _) = member::peer_cert(&issuer, key).await.unwrap();
        let mut config = torngat_store::default_config();
        config.max_in_snapshot_log_to_keep = 0;
        let wired = Arc::new(
            Wired::open(
                &dir.path().join("store"),
                id,
                uid,
                ca.cert_der(),
                cert,
                config,
            )
            .await
            .unwrap(),
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let tcp = loop {
            match tokio::net::TcpListener::bind(addr).await {
                Ok(tcp) => break tcp,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    assert!(tokio::time::Instant::now() < deadline, "{e}");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("{e}"),
            }
        };
        let listener = if formers {
            wired.controller_listener()
        } else {
            wired.listener(None)
        };
        let listener = listener
            .with_renewal(torngat_controller::member_certs::renewal_signer(
                wired.store.clone(),
                ca.clone(),
            ))
            .with_api_certificates(torngat_controller::member_certs::api_signer(
                wired.store.clone(),
                ca.clone(),
            ));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serve = tokio::spawn(async move {
            let _ = listener
                .serve(tcp, async {
                    let _ = stopped.await;
                })
                .await;
        });
        Self {
            id,
            node,
            spki: spki.clone(),
            addr,
            wired,
            ca: ca.clone(),
            uid,
            key: key.clone(),
            dir,
            formers,
            stop: Some(stop),
            tasks: vec![serve],
        }
    }

    /// Stops it (its reconciler, its listener, its store) and starts it again from its
    /// directory, leading again, with its reconciler.
    async fn restart(&mut self) {
        self.stop().await;
        let dir = std::mem::replace(&mut self.dir, tempfile::tempdir().unwrap());
        let (ca, key) = (self.ca.clone(), (self.key.clone(), self.spki.clone()));
        *self = Self::start(self.id, &ca, self.uid, self.addr, &key, dir, self.formers).await;
        self.store()
            .raft()
            .wait(Some(Duration::from_secs(20)))
            .current_leader(self.id, "leader again")
            .await
            .unwrap();
        self.reconcile();
    }

    /// Initializes it as the only voter, leading, with its member record, as `init` does.
    async fn init(&self) {
        let s = self.store();
        s.initialize(BTreeMap::from([(1, Node::default())]))
            .await
            .unwrap();
        leading(s).await;
        let first = NewMember {
            node: self.node.clone(),
            kind: MemberKind::Controller,
            address: Some(self.addr),
            spki_sha256: self.spki.clone(),
        };
        torngat_members::init_first(s, first, OffsetDateTime::now_utc())
            .await
            .unwrap();
        torngat_members::pin(s, torngat_members::FIRST_ID, &self.spki)
            .await
            .unwrap();
    }

    /// Stops its reconciler's loop and the pins' stand-in (its listener and store run on).
    fn pause(&mut self) {
        for t in self.tasks.drain(1..) {
            t.abort();
        }
    }

    /// Runs the reconciler's loop on it, as `torngatd run` does (a pass every 100 ms).
    fn reconcile(&mut self) {
        let store = self.store().clone();
        // With the controller's first issuance in place (the standbys' certificates come from
        // the CA here): the key of each current member without a pin is pinned (#144 S1-3). And
        // the leader's removal pass, as the scheduler's round runs it: a removed record is cleared
        // once its node reports it (role removal).
        self.tasks.extend([
            tokio::spawn(membership::run(store.clone(), Duration::from_millis(100))),
            tokio::spawn(stand_in_pins(store.clone())),
            tokio::spawn(removal_pass(store, self.uid)),
        ]);
    }

    /// Takes a snapshot and drops the log it covers: a member that joins now gets the snapshot.
    async fn compact(&self) -> u64 {
        let s = self.store();
        let (log, _, _) = s.progress();
        // A snapshot covers what is applied when it is built, and the reconciler may just have
        // appended an entry (a learner added) not applied yet: without this wait the snapshot
        // can stop short of `log`, and no other one is built.
        applied(s, log).await;
        s.raft().trigger().snapshot().await.unwrap();
        s.raft()
            .wait(Some(Duration::from_secs(20)))
            .metrics(|m| m.snapshot.map(|l| l.index) >= Some(log), "snapshot")
            .await
            .unwrap();
        s.raft().trigger().purge_log(log).await.unwrap();
        log
    }

    /// The instruction its standby `id` at `addr` is told: join this cluster, this leader named.
    fn join(&self, id: NodeId, uid: ClusterUid, addr: SocketAddr) -> MemberInstruction {
        MemberInstruction {
            id,
            cluster_uid: uid.to_string(),
            kind: MemberKind::NonVoting,
            action: MemberAction::Join,
            address: Some(addr),
            leader: Some(MemberLeader {
                id: self.id,
                node: self.node.clone(),
                address: self.addr,
                spki_sha256: self.spki.clone(),
            }),
            run_controller: false,
        }
    }

    /// Whether it still leads and writes (its Raft did not stop on a fault).
    async fn running(&self) -> bool {
        put(self.store(), "still").await > 0 && self.store().group().leader == Some(self.id)
    }

    async fn stop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
        let _ = self.store().shutdown().await;
    }
}

/// Waits (up to 20 s) until `store` leads and has committed an entry of its own term.
async fn leading(store: &Store) {
    store
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .current_leader(store.id(), "leader")
        .await
        .unwrap();
    put(store, "first").await;
}

/// Writes `k` on the leader `store`, again while it answers "unavailable" (a loaded machine).
async fn put(store: &Store, k: &str) -> u64 {
    let key = Key::new("compute", ["members", k]).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        match store
            .put(key.clone(), k.as_bytes().to_vec(), Precondition::None)
            .await
        {
            Ok(r) => return r,
            Err(e @ (StoreError::Unavailable | StoreError::NotLeader { .. })) => {
                assert!(tokio::time::Instant::now() < deadline, "{e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("{e}"),
        }
    }
}

/// Waits (up to 30 s) until `store` has applied `index`.
async fn applied(store: &Store, index: u64) {
    store
        .raft()
        .wait(Some(Duration::from_secs(30)))
        .applied_index_at_least(Some(index), "applied")
        .await
        .unwrap();
}

/// Waits (up to 30 s) until member `id`'s record is `want` on `leader`.
async fn record_state(leader: &Store, id: NodeId, want: MemberState) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let m = torngat_members::read(leader).await.unwrap();
        let state = m.records().find(|(i, _)| *i == id).map(|(_, r)| r.state);
        if state == Some(want) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "member {id} never reached {want:?}: {state:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The standby `s2`'s node as the API makes it on `leader`: active, enrolled with `spki`; and its
/// record (`adding`) at `addr`. Its id.
async fn standby_record(leader: &Store, spki: &str, addr: SocketAddr) -> NodeId {
    standby_record_of(leader, "s2", spki, addr).await
}

/// [`standby_record`] for the node `node`.
async fn standby_record_of(leader: &Store, node: &str, spki: &str, addr: SocketAddr) -> NodeId {
    let node = name(node);
    // File keys accepted, as the API requires of a standby enrolled with one.
    let (space, path) = torngat_pki::TPM_POLICY_KEY;
    leader
        .put(
            Key::new(space, path).unwrap(),
            br#"{"required":false}"#.to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    torngat_controller::create_first_node(
        leader,
        &node,
        uid_of(spki),
        BTreeSet::from([torngat_api::node::Role::StandbyController]),
    )
    .await
    .unwrap();
    let k = torngat_controller::keys::node(&node).unwrap();
    let v = leader.get(&k).await.unwrap().unwrap();
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
    n.status.phase = NodePhase::Active;
    // The address an administrator gave with the role.
    n.spec.peer_address = Some(addr);
    leader
        .put(
            k,
            serde_json::to_vec(&n).unwrap(),
            Precondition::Revision(v.revision),
        )
        .await
        .unwrap();
    torngat_controller::identity::enroll(leader, &node, &identity(spki))
        .await
        .unwrap();
    let new = NewMember {
        node,
        kind: MemberKind::NonVoting,
        address: Some(addr),
        spki_sha256: spki.into(),
    };
    let id = torngat_members::create(leader, &new, OffsetDateTime::now_utc())
        .await
        .unwrap();
    torngat_members::pin(leader, id, spki).await.unwrap();
    id
}

/// The unique id of the node of key `spki` in these tests: its identity's and its record's (#181).
fn uid_of(spki: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, spki.as_bytes())
}

fn identity(spki: &str) -> NodeIdentity {
    let now = OffsetDateTime::now_utc();
    NodeIdentity {
        spki_sha256: spki.into(),
        key_storage: KeyStorage::File,
        issue_time: now,
        not_after: now + time::Duration::days(365),
        ek_sha256: None,
        ak_sha256: None,
        renewal_token: None,
        node_uid: Some(uid_of(spki)),
    }
}

/// The member keys the nodes of these tests hold, by the key their records name and the member
/// id: what [`stand_in_pins`] pins in place of the controller's first issuance (a key per id, #144
/// S1-6b).
static MADE: std::sync::Mutex<BTreeMap<(String, NodeId), MemberKey>> =
    std::sync::Mutex::new(BTreeMap::new());

/// The standby `s2` in `data`: its `node.json` as `node.json` is on disk now, and its peer
/// certificates from `ca` (in place of the controller). Its member key, when its issuer is asked
/// for an id (before its first start): `key`, the key its records name, for the first id it
/// holds; a new one for each later id, as the program makes one per id. Each is noted in [`MADE`]
/// for the leader to pin, and written again for its id when the file is not there.
fn ctx(data: &Path, ca: &Arc<Ca>, key: &MemberKey) -> member::tests::Node {
    let mut c = member::tests::ctx(data, ca);
    let (dir, key, ca, name) = (
        data.to_path_buf(),
        key.clone(),
        ca.clone(),
        c.cfg.name.clone(),
    );
    Arc::get_mut(&mut c.standby).unwrap().issuer = Box::new(move |id| {
        let mut made = MADE.lock().unwrap();
        let named = key.spki_sha256();
        let first = !made.keys().any(|(k, _)| *k == named);
        let held = made
            .entry((named, id))
            .or_insert_with(|| {
                if first {
                    key.clone()
                } else {
                    MemberKey::generate()
                }
            })
            .clone();
        drop(made);
        if !crate::member_key::path(&dir, id).exists() {
            held.write_to(&dir, id);
        }
        member::Issuer::Ca(ca.clone(), name.clone())
    });
    let guard =
        crate::meeting::Guard::new(tokio::time::Instant::now(), crate::meeting::Timing::QUICK);
    c.agent.guard = Arc::new(guard.clone());
    c.agent.on_loopback = true;
    c.replica = guard;
    c
}

/// The standby joins as `i` (what `torngatd` does on that instruction: its certificate, an empty
/// store with the cluster uid, its section), then starts its copy as `torngatd run` does.
async fn join_and_start(
    data: &Path,
    ca: &Arc<Ca>,
    key: &MemberKey,
    i: &MemberInstruction,
) -> member::Standby {
    member::tests::join_as(&ctx(data, ca, key), i)
        .await
        .unwrap();
    let c = ctx(data, ca, key);
    let m = c.cfg.member.clone().unwrap();
    assert_eq!(m.id, i.id);
    member::Standby::start(&c.standby, &m).await.unwrap()
}

/// After a restore, a standby of the backup kept is made a member of the restored cluster under a
/// new id (its old record removed) once it is reset (role removal's gate: not while its node
/// reports the old cluster's copy held). It joins under that new id, takes a snapshot of the
/// restored store and follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_restore_a_reset_standby_joins_under_its_new_id_and_follows() {
    let ca = Arc::new(Ca::generate().unwrap());
    let (old_uid, new_uid) = (uid(7), uid(8));
    let standby_at = address(ip(2));
    let mut old = Leader::open(&ca, old_uid, address(ip(1)), &member_key()).await;
    old.init().await;
    let (key, spki) = member_key();
    let old_id = standby_record(old.store(), &spki, standby_at).await;
    // Another standby, which the restore will not keep (off: it never joins).
    let (_, spki3) = member_key();
    standby_record_of(old.store(), "s3", &spki3, address(ip(4))).await;
    old.reconcile();
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    member::write_section(d, &node(None, Role::Agent), None).unwrap();
    let standby = join_and_start(d, &ca, &key, &old.join(old_id, old_uid, standby_at)).await;
    record_state(old.store(), old_id, MemberState::Ready).await;
    // Its reconciler stopped, the old cluster holds two more nodes with the role and no standby
    // record: s4's record being removed (mid-renewal), s5's records all removed.
    old.pause();
    let at = OffsetDateTime::now_utc();
    let (_, spki4) = member_key();
    let s4 = standby_record_of(old.store(), "s4", &spki4, address(ip(5))).await;
    torngat_members::set_state(
        old.store(),
        s4,
        &[MemberState::Adding],
        MemberState::Removing,
        at,
    )
    .await
    .unwrap();
    let (_, spki5) = member_key();
    let s5 = standby_record_of(old.store(), "s5", &spki5, address(ip(6))).await;
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(old.store(), s5, &[from], to, at)
            .await
            .unwrap();
    }
    let written = put(old.store(), "backup").await;
    applied(&standby.wired.store, written).await;
    let backup: Vec<_> = old
        .store()
        .export()
        .await
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.value))
        .collect();
    // The old controller is off for good.
    old.stop().await;

    // Restored on another machine (a new key, a new address), as `torngatd restore` fills it:
    // its store opened as the new member id the checks give.
    let keep = BTreeSet::from([name("s2")]);
    // The checks `restore` makes before its prompt, then its fill.
    let checked = crate::backup::check(&backup, &name("c1"), &keep).unwrap();
    let restored_id = checked.restorable.id;
    let new_at = address(ip(3));
    let new_key = member_key();
    let mut restored = Leader::open_as(restored_id, &ca, new_uid, new_at, &new_key, true).await;
    let s = restored.store().clone();
    s.initialize(BTreeMap::from([(restored_id, Node::default())]))
        .await
        .unwrap();
    // As `restore` opens it: leading, nothing written yet.
    s.raft()
        .wait(Some(Duration::from_secs(20)))
        .current_leader(restored_id, "leader")
        .await
        .unwrap();
    let filled = crate::backup::fill(
        &s,
        backup,
        &name("c1"),
        &identity(&new_key.1),
        (Some(new_at), &new_key.1),
        &keep,
        checked,
    )
    .await
    .unwrap();
    assert_eq!(filled.members.id, restored_id);
    assert_eq!(
        filled.members.standbys,
        vec![
            torngat_members::RestoredStandby {
                node: name("s2"),
                old: old_id,
                kept: true,
            },
            torngat_members::RestoredStandby {
                node: name("s3"),
                old: old_id + 1,
                kept: false,
            },
        ]
    );
    // Every node not named loses the role, whatever its records: s3 (a standby), s4 (being
    // removed), s5 (all removed). Restore made no member.
    assert_eq!(filled.roles_taken, vec![name("s3"), name("s4"), name("s5")]);
    let not_kept = ["s3", "s4", "s5"];
    let holds = async |n: &str| {
        let k = torngat_controller::keys::node(&name(n)).unwrap();
        let node: torngat_api::node::Node =
            serde_json::from_slice(&s.get(&k).await.unwrap().unwrap().value).unwrap();
        node.spec
            .roles
            .contains(&torngat_api::node::Role::StandbyController)
    };
    for n in not_kept {
        assert!(!holds(n).await, "{n}");
    }
    assert!(holds("s2").await, "kept");
    assert!(
        current_ids(&s, "s2").await.is_empty(),
        "restore makes no member"
    );
    // The running leader's reconciler makes the kept one a member again, under the role's checks,
    // which include that the node reports holding no membership (role removal): not while it
    // reports the old cluster's copy held.
    restored.reconcile();
    reports(&s, &name("s2"), d).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        current_ids(&s, "s2").await.is_empty(),
        "no member while the node holds the old cluster's"
    );
    // The standby still holds the old cluster's copy: reset, its report then says it cleared it.
    standby.stop().await.unwrap();
    reset(d, None, unasked).unwrap();
    reports(&s, &name("s2"), d).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let new_id = loop {
        if let [id] = current_ids(&s, "s2").await[..] {
            break id;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no member made for s2"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(new_id > s5, "a new id, never one given before");
    let mut last = 0;
    for i in 0..20 {
        last = put(&s, &format!("r{i}")).await;
    }
    let compacted = restored.compact().await;

    // Told to join the restored cluster under its new id.
    let standby = join_and_start(d, &ca, &key, &restored.join(new_id, new_uid, standby_at)).await;
    record_state(&s, new_id, MemberState::Ready).await;
    applied(&standby.wired.store, last).await;
    let (_, _, snapshot) = standby.wired.store.progress();
    assert!(
        snapshot >= compacted,
        "a snapshot: {snapshot} < {compacted}"
    );
    let after = put(&s, "after").await;
    applied(&standby.wired.store, after).await;
    let read = torngat_peer::read::ReadIndexClient::new(
        standby.wired.dialer.clone(),
        standby.wired.store.clone(),
    )
    .read(tokio::time::Instant::now() + Duration::from_secs(5))
    .await
    .unwrap();
    let backup_key = Key::new("compute", ["members", "backup"]).unwrap();
    assert!(
        read.get(&backup_key).unwrap().is_some(),
        "the backup's data"
    );
    let m = torngat_members::read(&s).await.unwrap();
    let old_state = m
        .records()
        .find(|(i, _)| *i == old_id)
        .map(|(_, r)| r.state);
    assert_eq!(old_state, Some(MemberState::Removed));
    // After the reconciler's many passes: none of the nodes not kept became a member again, and
    // none holds the role.
    for n in not_kept {
        assert!(
            current_ids(&s, n).await.is_empty(),
            "{n}: not kept, no member"
        );
        assert!(!holds(n).await, "{n}");
    }
    assert!(restored.running().await);
    standby.stop().await.unwrap();
    restored.stop().await;
}

// ---------- renew: a fresh copy within the cluster, from the administrator's side ----------

/// What the controller tells `node` of its membership, from `leader`'s records: a stand-in for the
/// controller's own derivation (`node_index`), which is tested there: join for a non-voting record
/// `adding`, `learner` or `ready`, leave once every record of the node is removed, nothing else.
async fn told(leader: &Store, node: &Name, uid: ClusterUid) -> Option<Vec<u8>> {
    let m = torngat_members::read(leader).await.ok()?;
    let (_, first) = m
        .records()
        .find(|(id, _)| *id == torngat_members::FIRST_ID)?;
    let i = match m.current(node).ok()? {
        Some((id, _, r))
            if r.kind == MemberKind::NonVoting
                && matches!(
                    r.state,
                    MemberState::Adding | MemberState::Learner | MemberState::Ready
                ) =>
        {
            MemberInstruction {
                id,
                cluster_uid: uid.to_string(),
                kind: r.kind,
                action: MemberAction::Join,
                address: r.address,
                leader: Some(MemberLeader {
                    id: torngat_members::FIRST_ID,
                    node: first.node.clone(),
                    address: first.address?,
                    spki_sha256: first.spki_sha256.clone(),
                }),
                run_controller: false,
            }
        }
        Some(_) => return None,
        None => {
            let (id, r) = m.records().filter(|(_, r)| &r.node == node).last()?;
            MemberInstruction {
                id,
                cluster_uid: uid.to_string(),
                kind: r.kind,
                action: MemberAction::Leave,
                address: None,
                leader: None,
                run_controller: false,
            }
        }
    };
    serde_json::to_vec(&i).ok()
}

/// The standby `s2` as `torngatd run` runs it: its membership loop and its program's standby
/// (`member::tests::membership`, `member::tests::Here`), started again
/// from `node.json` whenever it ends for a change of membership (the daemon restarts), fed with
/// what the controller tells it (`told`, from the leader in `leader`, read every 100 ms).
struct NodeLoop {
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl NodeLoop {
    fn start(
        data: &Path,
        ca: &Arc<Ca>,
        key: &MemberKey,
        leader: Arc<std::sync::Mutex<(Store, ClusterUid)>>,
    ) -> Self {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let (data, ca, key) = (data.to_path_buf(), ca.clone(), key.clone());
        let task = tokio::spawn(async move {
            loop {
                if *stopped.borrow() {
                    return;
                }
                // On a plain node, the loop empties the controller's directory at its start.
                let c = ctx(&data, &ca, &key);
                let (tell, told_rx) = tokio::sync::watch::channel(None);
                let leader = leader.clone();
                let node = c.cfg.name.clone();
                let reported = data.clone();
                let feed = tokio::spawn(async move {
                    loop {
                        let (l, cluster) = leader.lock().unwrap().clone();
                        reports(&l, &node, &reported).await;
                        let now = told(&l, &node, cluster).await;
                        tell.send_if_modified(|v| {
                            let changed = *v != now;
                            *v = now;
                            changed
                        });
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                });
                let (_left, left) = tokio::sync::watch::channel(false);
                let program = member::tests::Here::new(&c);
                let ended = member::tests::membership(c, program, told_rx, left, stopped.clone())
                    .await
                    .unwrap();
                feed.abort();
                match ended {
                    Ok(Some(_)) => continue,
                    Ok(None) => return,
                    Err(e) => {
                        eprintln!("membership loop: {e}");
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        });
        Self { stop, task }
    }

    async fn stop(self) {
        self.stop.send_replace(true);
        tokio::time::timeout(Duration::from_secs(20), self.task)
            .await
            .expect("the membership loop stops")
            .unwrap();
    }
}

/// What the controller's first issuance does for a standby whose certificate the CA signs here:
/// pins its key for each current member that has none, until it is stopped with its leader: the
/// key its node made for that id ([`MADE`]), once it made it; the key its record names for a node
/// these tests do not run.
async fn stand_in_pins(store: Store) {
    loop {
        if let Ok(m) = torngat_members::read(&store).await {
            for (id, r) in m.records() {
                if !r.is_current() || m.pin(id).is_some() {
                    continue;
                }
                let pin = {
                    let made = MADE.lock().unwrap();
                    match made.get(&(r.spki_sha256.clone(), id)) {
                        Some(held) => Some(held.spki_sha256()),
                        None if made.keys().any(|(k, _)| *k == r.spki_sha256) => None,
                        None => Some(r.spki_sha256.clone()),
                    }
                };
                if let Some(pin) = pin {
                    let _ = torngat_members::pin(&store, id, &pin).await;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The leader's removal pass (`torngat_controller::removals`), every 100 ms, as the scheduler's
/// round runs it, until it is stopped with its leader.
async fn removal_pass(store: Store, uid: ClusterUid) {
    loop {
        let _ = torngat_controller::removals::members_once(
            &store,
            Some(&uid),
            OffsetDateTime::now_utc(),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A stand-in for the node's agent (RR-2): what node `node` reports of its membership, from its
/// `node.json` in `data` as the agent builds it with every wipe done (these tests' member loop
/// wipes in-process), stored in its node record on `leader` when it changes. Nothing when the
/// node has no record there (a cluster that does not know it).
async fn reports(leader: &Store, node: &Name, data: &Path) {
    let Ok(cfg) = crate::node_config(data) else {
        return;
    };
    let now = crate::agent_side::membership_report(&cfg, crate::agent_side::Wiped::Done);
    let Ok(k) = torngat_controller::keys::node(node) else {
        return;
    };
    let Ok(Some(v)) = leader.get(&k).await else {
        return;
    };
    let Ok(mut n) = serde_json::from_slice::<torngat_api::node::Node>(&v.value) else {
        return;
    };
    if n.status.membership == now {
        return;
    }
    n.status.membership = now;
    let Ok(bytes) = serde_json::to_vec(&n) else {
        return;
    };
    // Another write meanwhile: the next look writes it again.
    let _ = leader
        .put(k, bytes, Precondition::Revision(v.revision))
        .await;
}

/// Waits (up to 30 s) until the leader `leader` knows member `id` holds its log up to `index`.
async fn follows(leader: &Store, id: NodeId, index: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let g = leader.group();
        if g.followers.get(&id).is_some_and(|(m, _)| *m >= Some(index)) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "member {id} never reached {index}: {g:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The ids of `node`'s records on `leader` that are not removed.
async fn current_ids(leader: &Store, node: &str) -> Vec<NodeId> {
    let m = torngat_members::read(leader).await.unwrap();
    m.records()
        .filter(|(_, r)| r.node.as_str() == node && r.is_current())
        .map(|(id, _)| id)
        .collect()
}

/// Waits (up to 30 s) until `node` has a current record other than `old` that is `ready`: its id.
async fn renewed(leader: &Store, node: &str, old: NodeId) -> NodeId {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let m = torngat_members::read(leader).await.unwrap();
        let found = m
            .records()
            .find(|(id, r)| *id > old && r.node.as_str() == node && r.state == MemberState::Ready);
        if let Some((id, _)) = found {
            return id;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no new member after {old}: {:?}, {:?}",
            m.records().collect::<Vec<_>>(),
            leader.group()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A cluster for the renewal tests: member 1 leading with its reconciler, the standby `s2`'s
/// record, and its node running its membership loop, a member with data (`ready`, following).
struct Renewal {
    ca: Arc<Ca>,
    cluster: ClusterUid,
    leader: Leader,
    shared: Arc<std::sync::Mutex<(Store, ClusterUid)>>,
    key: MemberKey,
    data: tempfile::TempDir,
    node: Option<NodeLoop>,
    first: NodeId,
    last: u64,
}

impl Renewal {
    async fn new() -> Self {
        Self::with(true).await
    }

    /// [`Renewal::new`], the leader's listener a voter's when `formers` ([`Leader::start`]).
    async fn with(formers: bool) -> Self {
        let ca = Arc::new(Ca::generate().unwrap());
        let cluster = uid(7);
        let (leader_at, standby_at) = (address(ip(1)), address(ip(2)));
        let mut leader = Leader::open_as(1, &ca, cluster, leader_at, &member_key(), formers).await;
        leader.init().await;
        let (key, spki) = member_key();
        let first = standby_record(leader.store(), &spki, standby_at).await;
        leader.reconcile();
        let data = tempfile::tempdir().unwrap();
        member::write_section(data.path(), &node(None, Role::Agent), None).unwrap();
        let shared = Arc::new(std::sync::Mutex::new((leader.store().clone(), cluster)));
        let node = NodeLoop::start(data.path(), &ca, &key, shared.clone());
        record_state(leader.store(), first, MemberState::Ready).await;
        let mut last = 0;
        for i in 0..20 {
            last = put(leader.store(), &format!("k{i}")).await;
        }
        follows(leader.store(), first, last).await;
        Self {
            ca,
            cluster,
            leader,
            shared,
            key,
            data,
            node: Some(node),
            first,
            last,
        }
    }

    /// The renewal an administrator asks for (`torngat member renew s2`).
    async fn renew(
        &self,
    ) -> Result<(NodeId, torngat_members::Record), torngat_members::MemberError> {
        torngat_members::renew(
            self.leader.store(),
            &name("s2"),
            OffsetDateTime::now_utc(),
            &[],
        )
        .await
    }

    /// After a renewal of member `old`: it ends `removed`, the node is member `new` (its section
    /// says so), which holds the log up to `from` (a snapshot, when the log was compacted before
    /// it joined) and follows a write made now; one current record; the leader writes on. `new`.
    async fn completes(&self, old: NodeId, from: u64) -> NodeId {
        let s = self.leader.store();
        record_state(s, old, MemberState::Removed).await;
        let new = renewed(s, "s2", old).await;
        follows(s, new, from).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while crate::node_config(self.data.path())
            .unwrap()
            .member
            .map(|m| m.id)
            != Some(new)
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the node is not member {new}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let after = put(s, "after").await;
        follows(s, new, after).await;
        assert_eq!(current_ids(s, "s2").await, vec![new], "one current record");
        assert!(
            self.leader.running().await,
            "the leader's Raft did not stop"
        );
        new
    }

    async fn stop(mut self) {
        if let Some(n) = self.node.take() {
            n.stop().await;
        }
        self.leader.stop().await;
    }
}

/// A standby with data is renewed while everything runs: its record ends `removed`, the
/// reconciler makes it a new member (a new id) as its node still holds the role, and the node,
/// told of that later membership of its cluster, wipes its copy, joins under the new id, takes a
/// snapshot (the leader's log was compacted before it joined) and follows. The leader runs
/// throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewed_standby_gets_a_new_id_takes_a_snapshot_and_follows() {
    let r = Renewal::new().await;
    let compacted = r.leader.compact().await;
    assert!(compacted >= r.last);
    // A writer runs from before the renewal until the new member follows: every write succeeds
    // (`put` fails the test on any error but a retried "unavailable"), and none is lost.
    let leader = r.leader.store().clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = tokio::spawn({
        let (leader, stop) = (leader.clone(), stop.clone());
        async move {
            let mut written = Vec::new();
            let mut i = 0;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                let k = format!("during{i}");
                let rev = put(&leader, &k).await;
                written.extend([(k, rev)]);
                i += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            written
        }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (id, rec) = r.renew().await.unwrap();
    assert_eq!((id, rec.state), (r.first, MemberState::Removing));
    // The standby's store is held by its membership loop, which does not expose it: that it took
    // a snapshot follows from the leader's side. Its log was compacted (purged) up to `compacted`
    // before the new member joined with an empty store, so the new member can hold the log up to
    // there only by a snapshot.
    let new = r.completes(r.first, compacted).await;
    assert!(new > r.first, "a new id, never one given before");
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let written = writer.await.unwrap();
    assert!(
        written.len() > 5,
        "writes made during the renewal: {}",
        written.len()
    );
    for (k, rev) in &written {
        let v = leader
            .get(&Key::new("compute", ["members", k]).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(v.revision, *rev, "{k} kept");
    }
    let (_, last) = written.last().unwrap();
    follows(&leader, new, *last).await;
    r.stop().await;
}

/// The leader restarts right after the renewal (its reconciler, store and listener stopped, then
/// started again from its directory): the next leader's passes complete it from what the store
/// and Raft say.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_restart_in_the_middle_of_a_renewal_completes_it() {
    let mut r = Renewal::new().await;
    r.renew().await.unwrap();
    r.leader.restart().await;
    *r.shared.lock().unwrap() = (r.leader.store().clone(), r.cluster);
    let last = r.last;
    r.completes(r.first, last).await;
    r.stop().await;
}

/// Renewing twice: the second renewal while the first is under way is refused (the record is
/// being removed) and changes nothing; a renewal of the new member, once ready, renews again.
/// Each time one current record, under a higher id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renewing_twice_ends_with_one_current_record() {
    let r = Renewal::new().await;
    r.renew().await.unwrap();
    let again = r.renew().await;
    assert!(
        matches!(
            again,
            Err(torngat_members::MemberError::State {
                state: MemberState::Removing,
                ..
            })
        ),
        "{again:?}"
    );
    let second = r.completes(r.first, r.last).await;
    let (id, _) = r.renew().await.unwrap();
    assert_eq!(id, second);
    let third = r.completes(second, r.last).await;
    assert!(third > second && second > r.first);
    r.stop().await;
}

/// `torngatd member reset` run while the cluster still holds the standby's record (the wrong
/// command for a fresh copy in a running cluster) is harmless: the node does not join that
/// membership again (its mark in `node.json`), the leader and the record are not disturbed; after
/// `torngat member renew` it joins under the new id, and the mark goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_in_its_own_cluster_waits_for_a_renewal() {
    let mut r = Renewal::new().await;
    r.node.take().unwrap().stop().await;
    reset(r.data.path(), None, unasked).unwrap();
    let mark = crate::node_config(r.data.path()).unwrap().cleared_member;
    assert_eq!(
        mark.map(|c| (c.cluster, c.id)),
        Some((r.cluster.to_string(), r.first))
    );
    r.node = Some(NodeLoop::start(
        r.data.path(),
        &r.ca,
        &r.key,
        r.shared.clone(),
    ));
    // Told to join under the id it cleared, for a while: not taken.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let cfg = crate::node_config(r.data.path()).unwrap();
    assert!(cfg.member.is_none() && cfg.cleared_member.is_some());
    assert!(!member::store_dir(r.data.path()).exists());
    assert_eq!(current_ids(r.leader.store(), "s2").await, vec![r.first]);
    assert!(r.leader.running().await);
    // Renewed: it joins under the new id; the mark goes.
    r.renew().await.unwrap();
    let last = r.last;
    r.completes(r.first, last).await;
    assert!(
        crate::node_config(r.data.path())
            .unwrap()
            .cleared_member
            .is_none()
    );
    r.stop().await;
}
/// A reset given a controller address (`--controller`) removes the node's list of controllers, as
/// `set-controller` does: the node dials that address, not a list of the cluster it leaves. Without
/// one, the list is kept (a former voter keeps its list) and so is the fence either way.
#[test]
fn a_reset_with_a_controller_address_forgets_the_list() {
    let list = torngat_agent::controllers::LIST_FILE;
    let fence = torngat_agent::controllers::FENCE_FILE;
    for (had, given) in [
        (None, Some("192.0.2.7:7443")),
        (Some("192.0.2.1:7443"), None),
    ] {
        let cfg = NodeConfig {
            controller: had.map(Into::into),
            ..node(Some(section(4, MemberKind::Controller)), Role::Controller)
        };
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        standby_state(d, &cfg);
        std::fs::write(d.join(list), b"{}").unwrap();
        std::fs::write(d.join(fence), b"{}").unwrap();
        let r = reset(d, given, || Ok(zeroize::Zeroizing::new("yes\n".to_owned()))).unwrap();
        assert_eq!(!d.join(list).exists(), given.is_some(), "{given:?}");
        assert_eq!(r.wiped.contains(&d.join(list)), given.is_some());
        assert!(d.join(fence).exists());
    }
}

// ---------- a controller member removed while its daemon was stopped (#241) ----------

/// #241: a controller member removed while its daemon was stopped (spec 240, section 4, step 1),
/// its `node.json` giving it the controller's role, is started again as `run_controller` starts
/// it (the follower of its membership beside its store, and the start of its services,
/// `open_member` and `start_services`), then told to leave, as the controller tells a node whose
/// records are all removed. Its services do not start (its record is removed), so it never reads
/// anything of the store; it holds the list of controllers its agent took while it was a
/// controller (the other controller, `c1`). It ends its membership (`node.json` written back with
/// an agent's role and no section), whatever its services' start made of the cluster, once its
/// leave guard allows it. (Before PR 7b the leave waited for the first controller's id, which only
/// a start of its services read: it never ended.)
///
/// Changed by S1-6b fix round 1 (B1; before: its real leave guard allowed the end within 10 s).
/// Its leave guard holds the end: removed while it was stopped, its replica knows no leader (the
/// leader took it out of Raft meanwhile), its record is never read `removed` and the leader never
/// refuses it, so it has no evidence (question Q10-2 of #144). It passed before only on
/// "out of the committed membership as a voter", which a controller member that is still a
/// learner always is: the false evidence B1 removes (a live one recorded it too). The end itself
/// is then shown with an open guard, as the test of what a leave does. Renamed in fix round 3
/// (was `a_controller_member_removed_while_stopped_leaves_once_started_again`).
///
/// The leader's listener here takes no former address, so that nothing gives it evidence. A
/// voter's listener refuses it as removed (Q10-2 a′: `meeting::tests`,
/// `a_member_removed_while_stopped_gets_its_evidence_from_a_voter`), except while a recovery's old
/// voter has not left or its record is void: there a member is held as it is here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_member_removed_while_stopped_is_held_without_evidence_and_leaves_with_it() {
    let mut r = Renewal::with(false).await;
    let s = r.leader.store().clone();
    // A controller member: the standby made one (its record), its replica following.
    torngat_members::make_controller(&s, r.first, OffsetDateTime::now_utc(), &[])
        .await
        .unwrap();
    let last = put(&s, "made-a-controller").await;
    follows(&s, r.first, last).await;
    // Its daemon stops; meanwhile it is removed.
    r.node.take().unwrap().stop().await;
    torngat_members::set_state_of(
        &s,
        r.first,
        MemberKind::Controller,
        &[MemberState::Learner, MemberState::Ready],
        MemberState::Removing,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    record_state(&s, r.first, MemberState::Removed).await;
    // Its disk as a controller member's whose role is the controller's: the section of a
    // controller with data, the cluster CA, and the list its agent kept (the other controller).
    let d = r.data.path();
    let mut cfg = crate::node_config(d).unwrap();
    let mut section = cfg.member.clone().unwrap();
    assert_eq!(section.id, r.first);
    section.kind = MemberKind::Controller;
    section.bootstrap = None;
    cfg.role = Role::Controller;
    member::write_section(d, &cfg, Some(section)).unwrap();
    crate::private_dir(&d.join("pki")).unwrap();
    r.ca.save(&d.join("pki")).unwrap();
    crate::member::tests::list(d, &[("c1", torngat_members::FIRST_ID, 1)]);
    let cfg = crate::node_config(d).unwrap();
    let section = cfg.member.clone().unwrap();
    // Its agent, not reached here (the node's certificate is not renewed).
    let agent = Arc::new(
        crate::program::Agent::unreachable(&d.join("agent.sock"), r.ca.cert_pem(), section.id)
            .unwrap(),
    );
    // Started again: the agent's membership loop (its leave), and the program as `run_controller`
    // starts.
    let (tell, instructions) = tokio::sync::watch::channel(None::<Vec<u8>>);
    let guard =
        crate::meeting::Guard::new(tokio::time::Instant::now(), crate::meeting::Timing::QUICK);
    let (_left, left) = tokio::sync::watch::channel(false);
    let leave = tokio::spawn(member::tests::follow_as_controller(
        d.to_path_buf(),
        instructions,
        guard.clone(),
        left,
    ));
    let (opened, ..) = crate::open_member(d, &section, &cfg.name).await.unwrap();
    // Its replica's leaders watched for the leave guard, as `run_controller` does.
    guard.follow(opened.wired.clone());
    let reports = crate::program::Reports::default();
    let started = crate::start_services(
        d,
        &cfg.name,
        (&agent, &reports),
        &opened,
        &Default::default(),
        (
            &crate::seam_sockets::SeamAt::Test(d.join("seam")),
            torngat_seam::server::Program::new(torngat_seam::Mode::Services),
        ),
    )
    .await;
    let after = match &started {
        Ok(_) => panic!("the services of a removed member started"),
        Err(e) => (crate::after_start(&**e), e.to_string()),
    };
    assert_ne!(after.0, crate::AfterStart::Fatal, "{}", after.1);
    // Told to leave: every record of its node is removed.
    let i = told(&s, &name("s2"), r.cluster).await.unwrap();
    let parsed: MemberInstruction = serde_json::from_slice(&i).unwrap();
    assert_eq!((parsed.action, parsed.id), (MemberAction::Leave, r.first));
    tell.send_replace(Some(i.clone()));
    let mut leave = leave;
    let held = tokio::time::timeout(crate::meeting::Timing::QUICK.no_leader * 3, &mut leave).await;
    assert!(held.is_err(), "ended without evidence: {held:?}");
    let kept = crate::node_config(d).unwrap();
    assert_eq!(
        (kept.role, kept.member.map(|m| m.id)),
        (Role::Controller, Some(r.first))
    );
    leave.abort();
    let _ = leave.await;
    // With an open guard (the evidence given), the leave goes on.
    let (tell, instructions) = tokio::sync::watch::channel(None::<Vec<u8>>);
    let (_left, left) = tokio::sync::watch::channel(false);
    let leave = tokio::spawn(member::tests::follow_as_controller(
        d.to_path_buf(),
        instructions,
        crate::meeting::Guard::open(),
        left,
    ));
    tell.send_replace(Some(i));
    let ended = tokio::time::timeout(Duration::from_secs(10), leave).await;
    let cfg = crate::node_config(d).unwrap();
    assert!(
        matches!(ended, Ok(Ok(Ok(_)))),
        "its membership did not end: {ended:?}"
    );
    assert_eq!((cfg.role, cfg.member), (Role::Agent, None));
    opened.wired.store.shutdown().await.unwrap();
    r.leader.stop().await;
}
// ---------- after a recovery: the standbys of a recovered controller (#234) ----------

/// What `torngatd recover-store` writes of the members and roles, on the leader of `r` (the only
/// voter): every other membership ended ([`torngat_members::recovery::recover`]) and the role
/// `standby-controller` taken from the nodes not in `keep` (`backup::set_roles`). Both with the
/// reconciler stopped, as `recover-store` writes them while the daemon is stopped: a pass between
/// them would make a node not kept, which still holds the role, a member again.
async fn recovered(r: &mut Renewal, keep: &BTreeSet<Name>) {
    r.leader.pause();
    let s = r.leader.store();
    torngat_members::recovery::recover(s, 1, keep, OffsetDateTime::now_utc())
        .await
        .unwrap();
    // The recovered controller is enrolled, as `torngatd init` or a restore left it: its record,
    // made here, takes its identity's node id (#181).
    s.put(
        torngat_controller::keys::node_identity(&name("c1")).unwrap(),
        serde_json::to_vec(&identity("c1")).unwrap(),
        Precondition::None,
    )
    .await
    .unwrap();
    // Again on a lost compare-and-swap (its edits are idempotent): a write of a task paused
    // above, proposed before it was stopped, or the standby's own report can land between a
    // read and its write (#139). `recover-store` writes while the daemon is stopped, alone.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        match crate::backup::set_roles(s, &name("c1"), keep, (vec![name("s2")], vec![]), None).await
        {
            Ok(_) => break,
            Err(e)
                if matches!(
                    e.downcast_ref::<torngat_store::StoreError>(),
                    Some(torngat_store::StoreError::PreconditionFailed { .. })
                ) =>
            {
                assert!(tokio::time::Instant::now() < deadline, "{e}");
            }
            Err(e) => panic!("{e}"),
        }
    }
    r.leader.reconcile();
}

/// Waits (up to 30 s) until the node's `node.json` names member `want` (`None`: no membership).
async fn member_of(data: &Path, want: Option<NodeId>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while crate::node_config(data).unwrap().member.map(|m| m.id) != want {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the node is not member {want:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// After a recovery that keeps the standby `s2` (`--keep-standby s2`): its membership is ended, the
/// reconciler makes it a new one (its node holds the role), and the node, told of that later
/// membership of its own cluster (the cluster uid is kept), wipes its copy, joins under the new
/// id and follows, with no `torngatd member reset` (owner's decision, 2026-12-08).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_recovery_a_kept_standby_rejoins_by_itself() {
    let mut r = Renewal::new().await;
    recovered(&mut r, &BTreeSet::from([name("s2")])).await;
    let s = r.leader.store();
    record_state(s, r.first, MemberState::Removed).await;
    let new = renewed(s, "s2", r.first).await;
    assert!(new > 1000, "an id past the recovery's gap: {new}");
    follows(s, new, r.last).await;
    member_of(r.data.path(), Some(new)).await;
    let after = put(s, "after").await;
    follows(s, new, after).await;
    assert_eq!(current_ids(s, "s2").await, vec![new], "one current record");
    r.stop().await;
}

/// After a recovery that does not keep the standby `s2`: its membership is ended and its role
/// taken; the node, told to leave, ends its membership, and no new one is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_recovery_a_standby_not_kept_is_told_to_leave() {
    let mut r = Renewal::new().await;
    recovered(&mut r, &BTreeSet::new()).await;
    let s = r.leader.store();
    record_state(s, r.first, MemberState::Removed).await;
    member_of(r.data.path(), None).await;
    // A whole pass of the reconciler after the node left, retried while it fails beside the
    // running loop's.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while let Err(e) = membership::reconcile_once(s, OffsetDateTime::now_utc()).await {
        assert!(tokio::time::Instant::now() < deadline, "no whole pass: {e}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(current_ids(s, "s2").await.is_empty(), "no new member");
    r.stop().await;
}

/// #144 S1-3: a member that does not hold the CA renews its peer certificate, while it is valid,
/// with the leader on its peer connection (the listener and the signer `torngatd run` gives a
/// voter that holds the CA): a certificate for its member key and its node, kept on disk. Once it
/// expired it asks on its control connection (`IssueMemberCertificates`), not on the peer
/// connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_renews_on_its_peer_connection_while_its_certificate_is_valid() {
    let ca = Arc::new(Ca::generate().unwrap());
    let cluster = uid(7);
    let mut leader = Leader::open(&ca, cluster, address(ip(1)), &member_key()).await;
    leader.init().await;
    let standby_at = address(ip(2));
    let (key, spki) = member_key();
    let id = standby_record(leader.store(), &spki, standby_at).await;
    leader.reconcile();
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    member::write_section(d, &node(None, Role::Agent), None).unwrap();
    let standby = join_and_start(d, &ca, &key, &leader.join(id, cluster, standby_at)).await;
    // The agent's socket (#144 step 1, S1-6: the agent asks on its control connection for the
    // program): a listener that only counts the connections made to it.
    let socket = d.join("agent.sock");
    let control = tokio::net::UnixListener::bind(&socket).unwrap();
    let (called, mut calls) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((conn, _)) = control.accept().await {
            let _ = called.send(());
            drop(conn);
        }
    });
    let agent = crate::program::Agent::unreachable(&socket, ca.cert_pem(), id).unwrap();
    let issuer = Issuer::Agent(Arc::new(agent), d.to_path_buf(), name("s2"), id);
    let now = OffsetDateTime::now_utc();
    let valid = now + time::Duration::days(1);

    // Its key pinned (the signer takes one request a minute, refused or not) and, joined, its
    // store knowing its leader.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while torngat_members::read(leader.store())
        .await
        .unwrap()
        .pin(id)
        .is_none()
    {
        assert!(tokio::time::Instant::now() < deadline, "no pin");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let chain = loop {
        match issuer.renew(&key, Some(&standby.wired), valid).await {
            Ok(chain) => break chain,
            Err(e) => {
                assert!(tokio::time::Instant::now() < deadline, "{e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    let leaf = chain.first().unwrap();
    assert_eq!(torngat_pki::spki_der(leaf).unwrap(), key.spki());
    assert_eq!(torngat_pki::member::peer_name(leaf).unwrap(), name("s2"));
    assert!(torngat_pki::issued_by(leaf, ca.cert_der()));
    let kept = std::fs::read(d.join(member::MEMBER_DIR).join("peer.pem")).unwrap();
    let kept = torngat_pki::pem_certs(&kept).unwrap();
    assert_eq!(
        kept.first().map(Vec::as_slice),
        Some(leaf.as_ref()),
        "kept on disk"
    );
    assert!(
        calls.try_recv().is_err(),
        "nothing asked on the control connection"
    );

    // Expired: the control connection (unanswered here), not the peer connection.
    let expired = now - time::Duration::seconds(1);
    assert!(
        issuer
            .renew(&key, Some(&standby.wired), expired)
            .await
            .is_err()
    );
    assert!(
        calls.recv().await.is_some(),
        "asked on the control connection"
    );
    standby.stop().await.unwrap();
    leader.stop().await;
}

/// The client of [`api_get`]: it trusts the cluster CA `ca` alone and verifies the server as
/// `platform.torngat` (as the CLI does for an operator's command), presenting the administrator key
/// file `key` if given, and resumes no session.
fn api_client(ca: &Ca, key: Option<&str>) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der().to_vec()))
        .unwrap();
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
    // Each connection a full handshake: a resumed one shows the certificate of the first.
    c.resumption = rustls::client::Resumption::disabled();
    Arc::new(c)
}

/// `GET path` on the operators' API at `at` with `client`: the leaf certificate the server
/// presented, the status, and the `Location` header if any. `None` while nothing there answers TLS.
async fn api_get(
    client: &Arc<rustls::ClientConfig>,
    at: SocketAddr,
    path: &str,
) -> Option<(Vec<u8>, u16, Option<String>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tcp = tokio::net::TcpStream::connect(at).await.ok()?;
    let name = rustls::pki_types::ServerName::try_from("platform.torngat").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(client.clone())
        .connect(name, tcp)
        .await
        .ok()?;
    let leaf = tls.get_ref().1.peer_certificates()?.first()?.to_vec();
    let req = format!("GET {path} HTTP/1.1\r\nHost: platform.torngat\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.ok()?;
    let mut answer = Vec::new();
    let _ = tls.read_to_end(&mut answer).await;
    let answer = String::from_utf8_lossy(&answer);
    let status = answer.split(' ').nth(1)?.parse().ok()?;
    let location = answer.lines().take_while(|l| !l.is_empty()).find_map(|l| {
        l.split_once(':')
            .filter(|(h, _)| h.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.trim().to_owned())
    });
    Some((leaf, status, location))
}

/// Where the serving program of a member whose directory is `data` keeps its certificates here.
fn serving_tls(data: &Path) -> PathBuf {
    data.join("serve").join("tls")
}

/// The standby `s2` of `leader` (its record as the API makes it, joined as `torngatd` does) with
/// its serving program, in this process ([`crate::serve::start`]) and its API on `at`; `before`
/// done on its data directory between its join and its start.
async fn standby_with_api(
    leader: &Leader,
    cluster: ClusterUid,
    data: &Path,
    at: crate::Addresses,
    before: impl FnOnce(&Path),
) -> (member::Standby, member::tests::Node, crate::serve::Running) {
    let standby_at = address(ip(2));
    let (key, spki) = member_key();
    let id = standby_record(leader.store(), &spki, standby_at).await;
    member::write_section(data, &node(None, Role::Agent), None).unwrap();
    let i = leader.join(id, cluster, standby_at);
    member::tests::join_as(&ctx(data, &leader.ca, &key), &i)
        .await
        .unwrap();
    before(data);
    let mut c = ctx(data, &leader.ca, &key);
    let seam = data.join("seam");
    Arc::get_mut(&mut c.standby).unwrap().seam = Some((
        name("s2"),
        crate::seam_sockets::SeamAt::Test(seam.clone()),
        torngat_seam::server::Program::new(torngat_seam::Mode::NoServices),
    ));
    let m = c.cfg.member.clone().unwrap();
    let standby = member::Standby::start(&c.standby, &m).await.unwrap();
    crate::private_dir(&data.join("serve")).unwrap();
    let serving = crate::serve::start(crate::serve::Args {
        data: data.join("serve"),
        at,
        with_parent: false,
        seam_dir: Some(seam),
    });
    let serving = tokio::time::timeout(Duration::from_secs(30), serving)
        .await
        .expect("the serving program found no controller program")
        .unwrap();
    (standby, c, serving)
}

/// The operators' API's two addresses for a standby, on two loopback addresses of their own; the
/// control and join endpoints' are not opened.
async fn api_at() -> crate::Addresses {
    crate::Addresses {
        platform_api: address(ip(1)),
        platform_api_tls: Some(address(ip(3))),
        control: address(ip(1)),
        join: address(ip(1)),
    }
}

/// An administrator key of the cluster of `leader`, written as `torngatd init` writes it: its key
/// file (certificate, then key) and the client that presents it.
async fn administrator(leader: &Leader) -> Arc<rustls::ClientConfig> {
    let (file, fp) = torngat_pki::admin::new_admin_key("t").unwrap();
    leader
        .store()
        .put(
            torngat_apiserver::admin_keys::admin_keys_key().unwrap(),
            torngat_apiserver::admin_keys::AdminKeys::one(name("t"), fp)
                .encode()
                .unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    api_client(&leader.ca, Some(&file))
}

/// The answer of [`api_get`] to the administrator `client` for `path` on the loopback listener
/// `at` once there is one that is not `503` (its copy without the keys yet), 60 s at most: the
/// loopback listener counts no refusal.
async fn api_up(
    client: &Arc<rustls::ClientConfig>,
    at: SocketAddr,
    path: &str,
) -> (Vec<u8>, u16, Option<String>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        match api_get(client, at, path).await {
            Some(got) if got.1 != 503 => return got,
            got => assert!(
                tokio::time::Instant::now() < deadline,
                "no API: {:?}",
                got.map(|g| g.1)
            ),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// #144 8c (Q37 a, Q38 a): a standby asks the leader, on its own peer connection, for an API
/// certificate for a key it made, and serves the operators' API with it on its two listeners, and
/// no customers' API (#571): a client that verifies `platform.torngat` against the cluster CA gets
/// the version there, an administrator's request is sent to the leader's operators' address
/// (`307`), and no key is `401` with no `Location`. The certificate and its key are its serving
/// program's (`tls/platform-api.*`,
/// #144 S2-6e), which asks through its controller program; the report to the agent never says that
/// it runs the services, and neither the control nor the join endpoint opens. Its stop takes the
/// API down: its serving program ends once nobody listens on its socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_serves_the_api_with_a_certificate_the_leader_issued() {
    let ca = Arc::new(Ca::generate().unwrap());
    let cluster = uid(7);
    let mut leader = Leader::open(&ca, cluster, address(ip(1)), &member_key()).await;
    leader.init().await;
    let admin = administrator(&leader).await;
    leader.reconcile();
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let at = api_at().await;
    // One that was a controller has the customers' pair from before #571: its serving program's no more.
    let (chain, key) = crate::certs::files(torngat_pki::ServerRole::Api);
    let old = |d: &Path| [chain, key].map(|f| serving_tls(d).join(f));
    let before = |d: &Path| {
        std::fs::create_dir_all(serving_tls(d)).unwrap();
        old(d)
            .iter()
            .for_each(|f| std::fs::write(f, "old").unwrap());
    };
    let (standby, c, mut serving) = standby_with_api(&leader, cluster, d, at, before).await;
    assert!(old(d).iter().all(|f| !f.exists()));

    let (leaf, status, _) = api_up(&admin, at.platform_api, "/v1/version").await;
    assert_eq!(status, 200);
    let on_network = at.platform_api_tls.unwrap();
    let network = api_get(&admin, on_network, "/v1/version").await.unwrap();
    assert_eq!((&network.0, network.1), (&leaf, 200));
    let dir = serving_tls(d);
    let kept = std::fs::read(dir.join(crate::standby_api::CHAIN)).unwrap();
    let kept = torngat_pki::pem_certs(&kept).unwrap();
    assert_eq!(
        kept.first(),
        Some(&leaf),
        "the chain kept is the one served"
    );
    assert!(torngat_pki::member::is_platform_certificate(&leaf));
    assert!(torngat_pki::issued_by(&leaf, ca.cert_der()));
    let key = std::fs::read_to_string(dir.join(crate::standby_api::KEY)).unwrap();
    assert_eq!(
        torngat_pki::spki_der(&leaf).unwrap(),
        torngat_pki::ca::node_key_spki(&key).unwrap(),
        "for the member's own API key"
    );
    let (_, status, location) = api_get(&admin, at.platform_api, "/v1/platform/nodes")
        .await
        .unwrap();
    assert_eq!(status, 307);
    assert_eq!(
        location.as_deref(),
        Some("https://127.0.0.1:8444/v1/platform/nodes"),
        "the leader's operators' address"
    );
    let anyone = api_client(&ca, None);
    let nodes = api_get(&anyone, at.platform_api, "/v1/platform/nodes")
        .await
        .unwrap();
    assert_eq!((nodes.1, nodes.2), (401, None));
    assert_eq!(
        c.standby.reports.now().services,
        None,
        "reported as running the services"
    );
    // E19. (No customers' listener either: they are the customers' program's, which waits here,
    // `a_switch_cut_before_the_restart_is_finished_at_the_next_start`.)
    for closed in [at.control, at.join] {
        assert!(tokio::net::TcpStream::connect(closed).await.is_err());
    }
    // #144 S2-8b: nor the liveness stream's socket, whose directory it does not even make.
    assert!(!d.join("seam").join(crate::seam_sockets::HEARD).exists());
    standby.stop().await.unwrap();
    let why = tokio::time::timeout(Duration::from_secs(20), serving.ended())
        .await
        .expect("the serving program outlived its controller program");
    assert_eq!(why, torngat_seam::client::Fault::NoServer.to_string());
    // Then it stops, as `torngatd serve` does: its listeners stand until that stop and are closed
    // by it, both (a process that ends would close them anyway: the stop itself is tested here).
    for up in [at.platform_api, on_network] {
        assert!(tokio::net::TcpStream::connect(up).await.is_ok(), "{up}");
    }
    tokio::time::timeout(crate::serve::STOP_LIMIT, serving.stop())
        .await
        .expect("the serving program's stop took too long");
    // The task that accepts holds the listener and closes it once it saw that its server is gone,
    // which under load can be just after the stop returned: both within 2 s of it.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    for down in [at.platform_api, on_network] {
        loop {
            match tokio::net::TcpStream::connect(down).await {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => break,
                r => assert!(
                    tokio::time::Instant::now() < deadline,
                    "the API outlived the member: {down}: {r:?}"
                ),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    leader.stop().await;
}

/// K2, S8-N4 (#144 S2-8c): on a member without the controller's services the scheduling program
/// waits for as long as its controller program runs, and after: that program binds the serving
/// socket alone, and the serving program no liveness socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scheduling_program_waits_on_a_member_without_the_services() {
    let ca = Arc::new(Ca::generate().unwrap());
    let cluster = uid(7);
    let mut leader = Leader::open(&ca, cluster, address(ip(1)), &member_key()).await;
    leader.init().await;
    let admin = administrator(&leader).await;
    leader.reconcile();
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let at = api_at().await;
    let (standby, _c, mut serving) = standby_with_api(&leader, cluster, d, at, |_| {}).await;
    let (_, status, _) = api_up(&admin, at.platform_api, "/v1/version").await;
    assert_eq!(status, 200);
    let seam = d.join("seam");
    let mut scheduling = tokio::spawn(crate::schedule::run(Some(seam.clone())));
    let waits = tokio::time::timeout(Duration::from_secs(4), &mut scheduling).await;
    assert!(waits.is_err(), "it ended beside a standby: {waits:?}");
    let socket = |dir: &str| seam.join(dir).join("seam.sock").exists();
    assert!(socket(crate::seam_sockets::SERVE));
    assert!(!socket(crate::seam_sockets::SCHEDULE));
    assert!(!seam.join(crate::seam_sockets::HEARD).exists());
    standby.stop().await.unwrap();
    let waits = tokio::time::timeout(Duration::from_secs(2), &mut scheduling).await;
    assert!(waits.is_err(), "it ended with the standby: {waits:?}");
    scheduling.abort();
    serving.ended().await;
    serving.stop().await;
    leader.stop().await;
}

/// #571: on a member without the controller's services the operators' program is answered too, on a
/// socket of its own, and lives as long as the serving program: it ends once that member's controller
/// program is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_operators_program_is_answered_on_a_member_without_the_services() {
    let ca = Arc::new(Ca::generate().unwrap());
    let cluster = uid(7);
    let mut leader = Leader::open(&ca, cluster, address(ip(1)), &member_key()).await;
    leader.init().await;
    leader.reconcile();
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let at = api_at().await;
    let (standby, _c, serving) = standby_with_api(&leader, cluster, d, at, |_| {}).await;
    let seam = d.join("seam");
    let operators = crate::platform::start(crate::platform::Args {
        data: d.join("platform"),
        with_parent: false,
        seam_dir: Some(seam.clone()),
    });
    let mut operators = tokio::time::timeout(Duration::from_secs(30), operators)
        .await
        .expect("no controller program answered it")
        .unwrap();
    let lives = tokio::time::timeout(Duration::from_secs(4), operators.ended()).await;
    assert!(lives.is_err(), "it ended beside a standby: {lives:?}");
    standby.stop().await.unwrap();
    for which in [crate::seam_sockets::SERVE, crate::seam_sockets::PLATFORM] {
        let socket = crate::seam_sockets::socket_in(&seam, which);
        assert!(!socket.exists(), "{which} left");
    }
    let ended = tokio::time::timeout(Duration::from_secs(30), operators.ended()).await;
    ended.expect("it outlives its controller program");
    operators.stop().await;
    serving.stop().await;
    leader.stop().await;
}

/// #144 8c: a standby that holds an API certificate due for renewal serves it at start, then asks
/// the leader for a new one, writes it and presents it from the next handshake on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_presents_its_renewed_api_certificate() {
    let ca = Arc::new(Ca::generate().unwrap());
    let cluster = uid(7);
    let mut leader = Leader::open(&ca, cluster, address(ip(1)), &member_key()).await;
    leader.init().await;
    let admin = administrator(&leader).await;
    leader.reconcile();
    let data = tempfile::tempdir().unwrap();
    let d = data.path();
    let at = api_at().await;
    let old = OffsetDateTime::now_utc() - time::Duration::days(25);
    let issuer = ca.clone();
    let (standby, _c, _serving) = standby_with_api(&leader, cluster, d, at, |d| {
        let files = crate::standby_api::Files {
            dir: serving_tls(d),
            ca_der: issuer.cert_der().to_vec(),
        };
        let key = files.key().unwrap();
        let csr = crate::promotion::csr(&key).unwrap();
        let chain = issuer
            .sign_member_csr(torngat_pki::MemberServer::Platform, &name("s2"), &csr, old)
            .unwrap()
            .chain_pem;
        std::fs::write(files.dir.join(crate::standby_api::CHAIN), chain).unwrap();
    })
    .await;
    let renewed = OffsetDateTime::now_utc() + time::Duration::days(29);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut served = Vec::new();
    loop {
        let (leaf, status, _) = api_up(&admin, at.platform_api, "/v1/version").await;
        assert_eq!(status, 200);
        let v = torngat_pki::Validity::of(&leaf).unwrap();
        served.push(v.not_after);
        if v.not_after > renewed {
            let kept = serving_tls(d).join(crate::standby_api::CHAIN);
            let kept = torngat_pki::pem_certs(&std::fs::read(kept).unwrap()).unwrap();
            assert_eq!(kept.first(), Some(&leaf), "presented, not written");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never renewed: {served:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    standby.stop().await.unwrap();
    leader.stop().await;
}
