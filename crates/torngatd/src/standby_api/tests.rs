#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::sync::Mutex;

use torngat_api::Name;
use torngat_pki::{Ca, MemberServer};

use super::*;

/// What a test's leader was asked: the CSRs, and the member's key file as it was at each request.
type Asked = Arc<Mutex<Vec<(Vec<u8>, Option<String>)>>>;

/// A leader that records each request and answers with `answer` (given the CSR).
fn leader(
    dir: &Path,
    answer: impl Fn(&[u8]) -> Result<String, Failure> + Send + Sync + 'static,
) -> (Ask, Asked) {
    let asked: Asked = Arc::default();
    let (seen, key) = (asked.clone(), dir.join(KEY));
    let answer = Arc::new(answer);
    let ask: Ask = Arc::new(move |csr| {
        let held = std::fs::read_to_string(&key).ok();
        seen.lock().unwrap().push((csr.clone(), held));
        let answer = answer.clone();
        Box::pin(async move { answer(&csr) })
    });
    (ask, asked)
}

/// The certificate's files in the serving program's directory `data`, of the cluster CA `ca`.
fn files_in(data: &Path, ca: &Ca) -> Files {
    Files {
        dir: data.join("tls"),
        ca_der: ca.cert_der().to_vec(),
    }
}

fn learns(yes: bool) -> Learns {
    Arc::new(move || yes)
}

/// Its certificate side in `data`, of the cluster CA `ca`, asking `ask`.
fn certs(
    data: &Path,
    ca: &Ca,
    ask: Ask,
    learning: bool,
) -> (Certs, watch::Receiver<Option<Arc<CertSlot>>>) {
    let (slot, rx) = watch::channel(None);
    (
        Certs {
            files: files_in(data, ca),
            ask,
            learns: learns(learning),
            slot,
        },
        rx,
    )
}

/// What the leader signs for a CSR: the operators' API certificate, from `at`.
fn signed(ca: &Ca, csr: &[u8], at: OffsetDateTime) -> String {
    ca.sign_member_csr(MemberServer::Platform, &Name::new("s2").unwrap(), csr, at)
        .unwrap()
        .chain_pem
}

/// A leader that answers nothing.
fn none() -> Failure {
    Failure::Other("no leader known".into())
}

fn spki_of_csr(csr: &[u8]) -> String {
    torngat_pki::ca::csr_spki_sha256(csr).unwrap()
}

fn spki_of_key(pem: &str) -> String {
    torngat_pki::hex_sha256(&torngat_pki::ca::node_key_spki(pem).unwrap())
}

/// Case 1: the key is made once, written (0600) before its first request leaves the node, and the
/// same key is asked for again after a request that got nothing (as after a stop between the two).
#[tokio::test]
async fn the_api_key_is_made_once_and_before_its_request() {
    use std::os::unix::fs::PermissionsExt;
    let data = tempfile::tempdir().unwrap();
    let ca = Ca::generate().unwrap();
    let dir = data.path().join("tls");
    let (ask, asked) = leader(&dir, |_| Err(none()));
    let (c, _) = certs(data.path(), &ca, ask, true);
    for _ in 0..2 {
        assert!(matches!(c.attempt().await, Err(Failure::Other(_))));
    }
    let key = std::fs::read_to_string(dir.join(KEY)).unwrap();
    let mode = std::fs::metadata(dir.join(KEY))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), 2);
    for (csr, held) in asked.iter() {
        assert_eq!(
            held.as_deref(),
            Some(key.as_str()),
            "the key was not written first"
        );
        assert_eq!(spki_of_csr(csr), spki_of_key(&key));
    }
}

/// Case 4: a chain is kept and presented only for this member's key, under `platform.torngat`
/// alone, from the cluster CA, valid now. A chain for another key, for another name (the controller
/// certificate of the same key; `api.torngat`, as a leader of a release before #571 answers), of
/// another CA or expired is not kept; an answer of the leader that is one of them is neither
/// written nor presented. A chain left without its key is not presented: a new key is made, and
/// asked for.
#[tokio::test]
async fn a_certificate_for_another_key_or_name_is_not_kept() {
    let data = tempfile::tempdir().unwrap();
    let ca = Ca::generate().unwrap();
    let files = files_in(data.path(), &ca);
    let key = files.key().unwrap();
    let csr = crate::promotion::csr(&key).unwrap();
    let now = OffsetDateTime::now_utc();
    let s2 = Name::new("s2").unwrap();
    let other_key =
        crate::promotion::csr(&torngat_pki::ca::node_key().unwrap().serialize_pem()).unwrap();
    let other_ca = Ca::generate().unwrap();
    let good = signed(&ca, &csr, now);
    assert!(files.check(good.as_bytes(), &key, now).is_ok());
    let bad = [
        ("another key", signed(&ca, &other_key, now)),
        (
            "another name",
            ca.sign_member_csr(MemberServer::Controller, &s2, &csr, now)
                .unwrap()
                .chain_pem,
        ),
        ("api.torngat", {
            let validity = torngat_pki::Validity::starting(now, torngat_pki::MEMBER_LIFETIME);
            let api = torngat_pki::ServerRole::Api;
            ca.sign_server_csr(api, &csr, validity).unwrap().chain_pem
        }),
        ("another CA", signed(&other_ca, &csr, now)),
        (
            "expired",
            signed(
                &ca,
                &csr,
                now - torngat_pki::MEMBER_LIFETIME - time::Duration::days(1),
            ),
        ),
        ("empty", String::new()),
    ];
    for (what, chain) in &bad {
        assert!(files.check(chain.as_bytes(), &key, now).is_err(), "{what}");
        std::fs::write(files.dir.join(CHAIN), chain).unwrap();
        assert_eq!(files.kept(&key, now), None, "{what}");
        // The leader answers it: refused, nothing written or presented.
        std::fs::remove_file(files.dir.join(CHAIN)).unwrap();
        let answer = chain.clone();
        let (ask, _) = leader(&files.dir, move |_| Ok(answer.clone()));
        let (c, rx) = certs(data.path(), &ca, ask, true);
        assert!(
            matches!(c.attempt().await, Err(Failure::Other(_))),
            "{what}"
        );
        assert!(rx.borrow().is_none(), "{what}: presented");
        assert!(!files.dir.join(CHAIN).exists(), "{what}: written");
    }
    // A good chain whose key is gone: a new key is made, the chain is not presented, and the new
    // key is asked for.
    std::fs::write(files.dir.join(CHAIN), &good).unwrap();
    std::fs::remove_file(files.dir.join(KEY)).unwrap();
    let (ask, asked) = leader(&files.dir, |_| Err(none()));
    let (c, rx) = certs(data.path(), &ca, ask, true);
    assert!(matches!(c.attempt().await, Err(Failure::Other(_))));
    assert!(rx.borrow().is_none(), "a chain without its key presented");
    let new_key = std::fs::read_to_string(files.dir.join(KEY)).unwrap();
    assert_ne!(spki_of_key(&new_key), spki_of_key(&key));
    assert_eq!(
        spki_of_csr(&asked.lock().unwrap()[0].0),
        spki_of_key(&new_key)
    );
}

/// Case 3: a valid chain kept on disk is presented at start without asking anyone, also while the
/// member's own record does not learn yet; one due for renewal is presented too, and renewed once
/// its record learns: written, then presented in the same slot.
#[tokio::test]
async fn a_kept_certificate_is_served_without_asking() {
    let data = tempfile::tempdir().unwrap();
    let ca = Ca::generate().unwrap();
    let files = files_in(data.path(), &ca);
    let key = files.key().unwrap();
    let csr = crate::promotion::csr(&key).unwrap();
    let now = OffsetDateTime::now_utc();
    std::fs::write(files.dir.join(CHAIN), signed(&ca, &csr, now)).unwrap();
    let (ask, asked) = leader(&files.dir, |_| panic!("asked"));
    let (c, rx) = certs(data.path(), &ca, ask, false);
    assert_eq!(c.attempt().await.unwrap(), Step::Held);
    assert!(rx.borrow().is_some(), "not presented");
    assert!(asked.lock().unwrap().is_empty());

    // Due (25 of its 30 days gone): presented, then renewed once its own record learns.
    let old = now - time::Duration::days(25);
    std::fs::write(files.dir.join(CHAIN), signed(&ca, &csr, old)).unwrap();
    let ca2 = Ca::from_pem(ca.cert_pem(), &ca.key_pem()).unwrap();
    let (ask, asked) = leader(&files.dir, move |csr| {
        Ok(signed(&ca2, csr, OffsetDateTime::now_utc()))
    });
    let (c, rx) = certs(data.path(), &ca, ask.clone(), false);
    assert_eq!(c.attempt().await.unwrap(), Step::NotLearning);
    let slot = rx.borrow().clone().unwrap();
    assert!(
        slot.validity().not_after < now + time::Duration::days(6),
        "not the kept one"
    );
    assert!(asked.lock().unwrap().is_empty());
    let c = Certs {
        learns: learns(true),
        ..c
    };
    assert_eq!(c.attempt().await.unwrap(), Step::Held);
    assert!(
        Arc::ptr_eq(&slot, &rx.borrow().clone().unwrap()),
        "another slot"
    );
    assert!(slot.validity().not_after > now + time::Duration::days(29));
    let kept = std::fs::read(files.dir.join(CHAIN)).unwrap();
    assert_eq!(
        files.check(&kept, &key, now).unwrap(),
        slot.validity(),
        "not written"
    );
    assert_eq!(asked.lock().unwrap().len(), 1);
}

/// Case 6 (Q39 a): a leader of an earlier release refuses the call as unknown: no certificate is
/// presented (no listener), it is asked again every minute, never doubled, and said at most once
/// a minute (paused clock). Another failure doubles from a minute up to 16, said once. One held
/// already stays presented while the leader is older; only its renewal waits.
#[tokio::test(start_paused = true)]
async fn an_older_leader_means_no_api_said_once_a_minute() {
    let data = tempfile::tempdir().unwrap();
    let ca = Ca::generate().unwrap();
    let dir = data.path().join("tls");
    let (ask, asked) = leader(&dir, |_| Err(Failure::OlderLeader));
    let (c, rx) = certs(data.path(), &ca, ask, true);
    let mut waits = Waits::default();
    for _ in 0..5 {
        let r = c.attempt().await;
        assert!(matches!(r, Err(Failure::OlderLeader)), "{r:?}");
        let (pause, say) = waits.after(&r, Instant::now());
        assert_eq!((pause, say), (OLDER_LEADER_EVERY, Say::OlderLeader));
        // Anything sooner within the minute is not said again.
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(waits.after(&r, Instant::now()).1, Say::Nothing);
        tokio::time::advance(pause - Duration::from_secs(20)).await;
    }
    assert!(rx.borrow().is_none(), "a certificate presented");
    assert_eq!(asked.lock().unwrap().len(), 5);

    let mut waits = Waits::default();
    let other = || Err(Failure::Other("refused".into()));
    let pauses: Vec<_> = (0..7)
        .map(|_| waits.after(&other(), Instant::now()))
        .collect();
    let mins = |m: u64| Duration::from_secs(60 * m);
    assert_eq!(
        pauses.iter().map(|p| p.0).collect::<Vec<_>>(),
        [
            mins(1),
            mins(2),
            mins(4),
            mins(8),
            mins(16),
            mins(16),
            mins(16)
        ]
    );
    assert_eq!(pauses[0].1, Say::Failure("refused".into()));
    assert!(pauses[1..].iter().all(|p| p.1 == Say::Nothing));
    assert_eq!(
        waits.after(&Ok(Step::Held), Instant::now()),
        (LOOK_EVERY, Say::Nothing)
    );
    assert_eq!(
        waits.after(&other(), Instant::now()).0,
        mins(1),
        "not reset"
    );

    // Held, due, the leader older: still presented.
    let files = files_in(data.path(), &ca);
    let key = files.key().unwrap();
    let csr = crate::promotion::csr(&key).unwrap();
    let old = OffsetDateTime::now_utc() - time::Duration::days(25);
    std::fs::write(files.dir.join(CHAIN), signed(&ca, &csr, old)).unwrap();
    let (ask, _) = leader(&files.dir, |_| Err(Failure::OlderLeader));
    let (c, rx) = certs(data.path(), &ca, ask, true);
    assert!(matches!(c.attempt().await, Err(Failure::OlderLeader)));
    assert!(rx.borrow().is_some(), "the one held was dropped");
}

/// Case 20: a member's API goes before its peer listener and its store. Since #144 S2-6e the API
/// is its serving program's, whose unit systemd stops before the controller program's (it starts
/// after it), and the controller program stops that program's socket, then the peer listener,
/// then the store (`Standby::stop`, in that order).
#[test]
fn the_api_stops_before_the_store() {
    let unit = include_str!(
        "../../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-serve.service"
    );
    let has = |line: &str, unit_name: &str| {
        unit.lines()
            .filter_map(|l| l.strip_prefix(line))
            .any(|l| l.split(' ').any(|u| u == unit_name))
    };
    assert!(has("After=", "torngat-controller.service"));
    assert!(has("PartOf=", "torngat-controller.service"));
    let text = include_str!("../member.rs");
    let at = text
        .find("pub(crate) async fn stop(self) -> Res<()>")
        .unwrap();
    let body = &text[at..];
    let body = &body[..body.find("\n    }\n").unwrap()];
    let seam = body
        .find("seam.stop().await")
        .expect("the socket is stopped");
    let peer = body.find("self.stop.send(true)").unwrap();
    let store = body.find("shutdown()").unwrap();
    assert!(seam < peer && peer < store, "{body}");
}

/// A member that leaves removes its API key and certificate of a release before #144 S2-6e with
/// its member directory. (Since then they are the serving program's, in a directory the
/// controller program cannot open: the serving wipe removes them, S2-6f.)
#[test]
fn a_member_that_leaves_removes_its_api_key() {
    let data = tempfile::tempdir().unwrap();
    let ca = Ca::generate().unwrap();
    let dir = data.path().join(crate::member::MEMBER_DIR);
    crate::private_dir(&dir).unwrap();
    let (chain, key) = crate::certs::files(ServerRole::Api);
    let key_pem = crate::promotion::key(&dir.join(key)).unwrap();
    let csr = crate::promotion::csr(&key_pem).unwrap();
    let signed = signed(&ca, &csr, OffsetDateTime::now_utc());
    std::fs::write(dir.join(chain), signed).unwrap();
    crate::member::wipe(data.path()).unwrap();
    for f in [key, chain] {
        assert!(!dir.join(f).exists(), "{f} left");
    }
}

/// Nothing of the API certificate crosses the local protocol (#144 8c): its number stays 2, and
/// neither its messages and frames (`crates/local`) nor the agent's side name the API
/// certificate, its files, its key or its call (a scan of their source, as
/// `the_agent_side_names_nothing_of_the_controller` is).
#[test]
fn nothing_of_the_api_certificate_crosses_the_local_protocol() {
    // Its number is unchanged: nothing was added to it for the API certificate.
    assert_eq!(torngat_local::PROTOCOL, 2);
    let sources = [
        ("agent_side.rs", include_str!("../agent_side.rs")),
        (
            "local/message.rs",
            include_str!("../../../local/src/message.rs"),
        ),
        (
            "local/frame.rs",
            include_str!("../../../local/src/frame.rs"),
        ),
        ("local/lib.rs", include_str!("../../../local/src/lib.rs")),
        (
            "local/client.rs",
            include_str!("../../../local/src/client.rs"),
        ),
        (
            "local/server.rs",
            include_str!("../../../local/src/server.rs"),
        ),
    ];
    for (file, text) in sources {
        let text = text.to_lowercase();
        for word in [
            "api.key",
            "api.pem",
            "api.torngat",
            "platform.torngat",
            "standby_api",
            "api_cert",
            "apicert",
            "issueapicertificate",
            "api_certificate",
            "api certificate",
        ] {
            assert!(!text.contains(word), "{file} names {word}");
        }
    }
}

/// The listeners open only once a certificate is held, and one that cannot open, or whose address
/// is not known yet, is tried again (here every 50 ms) without ending, while the other serves
/// (#571): once its address is free, or known, it is up too.
#[tokio::test]
async fn a_listener_that_cannot_open_is_tried_again() {
    let data = tempfile::tempdir().unwrap();
    let store = torngat_store::Store::open(
        data.path(),
        1,
        torngat_store::default_config(),
        torngat_store::testnet::TestNet::default().factory(1),
    )
    .await
    .unwrap();
    let state = torngat_apiserver::AppState {
        seam: torngat_seam::Seam::serving(store.clone(), None),
        admin_keys: torngat_apiserver::admin_keys::KeyCache::new().unwrap(),
        ca_hash: torngat_pki::CaHash([0; 32]),
        cluster: torngat_store::ClusterUid::from_bytes([7; 16]),
        backup: torngat_apiserver::Backup::new(|| async { Ok(None) }),
        uploads: None,
        consoles: torngat_apiserver::Consoles::new(
            |_, _, _| async { Err(torngat_apiserver::ConsoleError::Unreachable) },
            |_, _, _| async { Err(torngat_apiserver::ConsoleError::Unreachable) },
        ),
        leader: torngat_members::leader::Leader::unnamed(store.clone()),
        current: torngat_members::leader::Current::new(store.clone()),
        runs: torngat_apiserver::Runs::NoServices,
        places: torngat_apiserver::places::Places::default(),
        loads: torngat_apiserver::load::Loads::default(),
        formulas: torngat_apiserver::Formulas::default(),
        scheduler: torngat_seam::SchedulerStatusHandle::default(),
        on_nodes: torngat_seam::InstancesByNode::default(),
    };
    let ca = Ca::generate().unwrap();
    let client = {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert_der().to_vec().into()).unwrap();
        let versions = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
            .with_safe_default_protocol_versions();
        let client = versions.unwrap().with_root_certificates(roots);
        tokio_rustls::TlsConnector::from(Arc::new(client.with_no_client_auth()))
    };
    // Whether the operators' API answers at `addr` (not merely that something listens there).
    let up = async |addr: SocketAddr| {
        let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
            return false;
        };
        let name = torngat_pki::PLATFORM_NAME.try_into().unwrap();
        let shaken = tokio::time::timeout(Duration::from_millis(500), client.connect(name, tcp));
        matches!(shaken.await, Ok(Ok(_)))
    };
    let wait_up = async |addr| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !up(addr).await {
            assert!(Instant::now() < deadline, "never opened: {addr}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (loopback, network) = (taken.local_addr().unwrap(), free.local_addr().unwrap());
    let known = Arc::new(Mutex::new(Some(network)));
    let asked = known.clone();
    let at = At {
        loopback,
        network: Arc::new(move || *asked.lock().unwrap()),
        retry: Duration::from_millis(50),
    };
    drop(free);
    let (tx, rx) = watch::channel(None);
    let stop = torngat_controller::Stop::never();
    let serving = tokio::spawn(serve_once_held(at.clone(), state.clone(), rx, stop.clone()));
    // No certificate: nothing listens.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let listens = std::net::TcpStream::connect(network).is_ok();
    assert!(!listens, "a listener without a certificate");
    let api = ca.issue_server(ServerRole::Platform).unwrap();
    let slot =
        CertSlot::from_pem(api.chain_pem.as_bytes(), api.key_pem.unwrap().as_bytes()).unwrap();
    let slot = Arc::new(slot);
    tx.send_replace(Some(slot.clone()));
    // The loopback address is taken: the network one opens, the other is tried again.
    wait_up(network).await;
    assert!(!up(loopback).await);
    assert!(!serving.is_finished(), "it gave up");
    drop(taken);
    wait_up(loopback).await;
    serving.abort();
    let _ = serving.await;

    // The network address is not known, then taken, then free: the loopback one serves meanwhile.
    // Other addresses: the ones above are free only once their connections are gone.
    let listen = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (free, taken) = (listen(), listen());
    let (loopback, network) = (free.local_addr().unwrap(), taken.local_addr().unwrap());
    drop(free);
    *known.lock().unwrap() = None;
    let at = At { loopback, ..at };
    let serving = tokio::spawn(serve(at, state, slot, stop));
    wait_up(loopback).await;
    *known.lock().unwrap() = Some(network);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!up(network).await && up(loopback).await);
    drop(taken);
    wait_up(network).await;
    assert!(!serving.is_finished(), "it gave up");
    serving.abort();
    store.shutdown().await.unwrap();
}
/// #144 8c, Q69 b: no request leaves while this member's own record does not learn (`adding`, as
/// right after its join), and one goes out once it does. The member records say so (read through
/// the handle since #144 S2-6e: `crate::serve::Members`): its own id, `learner` or `ready`, not
/// removed; another member's record counts for nothing, and records not read yet for no.
#[tokio::test]
async fn no_request_leaves_until_the_own_record_learns() {
    use torngat_api::node::MemberState::{Adding, Learner, Ready, Removed};
    let roster = crate::serve::Members::default();
    let own = |state| {
        let record = |id, state| {
            let r = torngat_members::Record {
                node: Name::new("s2").unwrap(),
                kind: torngat_api::node::MemberKind::NonVoting,
                state,
                address: None,
                spki_sha256: "ab".repeat(32),
                since: OffsetDateTime::now_utc(),
                keys_sent: None,
            };
            let value = torngat_members::encode(&r).unwrap();
            let row = torngat_store::Versioned { revision: 3, value };
            (torngat_members::record_key(id).unwrap(), row)
        };
        roster.set(Some(torngat_members::Members::from_rows([
            record(5, state),
            record(6, Learner),
        ])));
    };
    assert!(!roster.learns(5), "not read yet");
    own(Adding);
    assert!(!roster.learns(5), "adding");
    assert!(roster.learns(6), "learner");
    assert!(!roster.learns(7), "no record");
    own(Removed);
    assert!(!roster.learns(5), "removed");
    own(Ready);
    assert!(roster.learns(5), "ready");

    let data = tempfile::tempdir().unwrap();
    let ca = Ca::generate().unwrap();
    let dir = data.path().join("tls");
    let issuer = Ca::from_pem(ca.cert_pem(), &ca.key_pem()).unwrap();
    let (ask, asked) = leader(&dir, move |csr| {
        Ok(signed(&issuer, csr, OffsetDateTime::now_utc()))
    });
    own(Adding);
    let (c, rx) = certs(data.path(), &ca, ask, false);
    let known = roster.clone();
    let c = Certs {
        learns: Arc::new(move || known.learns(5)),
        ..c
    };
    for _ in 0..3 {
        assert_eq!(c.attempt().await.unwrap(), Step::NotLearning);
    }
    assert!(asked.lock().unwrap().is_empty(), "asked while adding");
    assert!(rx.borrow().is_none());
    own(Learner);
    assert_eq!(c.attempt().await.unwrap(), Step::Held);
    assert_eq!(asked.lock().unwrap().len(), 1);
    assert!(rx.borrow().is_some(), "not presented");
}
