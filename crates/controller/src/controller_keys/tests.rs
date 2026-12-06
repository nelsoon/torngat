//! `GetControllerSecrets` on the controller's side: a leader and a learner on the in-process
//! Raft network, the node played on its `Requests` link with a software attestation key and a real
//! boot's event log (`torngat_attest::testing`). With a real (software) TPM and the node's own
//! side: `tests/join_tpm.rs`. Each refusal is set up from a state in which the keys are given, with
//! one thing changed, and the keys are given again once it is changed back where it can be: so
//! each test fails without its check.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use torngat_api::node::BootReason;
use torngat_attest::testing::{BOOT_LOG, SoftAk, policy_of};
use torngat_pki::Ca;
use torngat_proto::v1::{BootQuote, Failed, NodeAnswer, node_answer, node_request};
use torngat_store::testnet::TestNet;
use torngat_store::{Node, Precondition, Store, default_config};

use super::*;

fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

/// The controller member's node.
fn c2() -> Name {
    n("c2")
}

/// A leader (`c1`, member 1, holding the CA and the platform key) and a learner (`c2`, member 2,
/// a controller record `learner`, caught up, enrolled with a TPM key and an attestation key), the
/// cluster's boot setting accepting the boot of `BOOT_LOG`.
struct Fixture {
    ctl: Controller,
    learner: Store,
    ca: Arc<Ca>,
    platform: Arc<torngat_keys::PlatformKey>,
    ak: Arc<SoftAk>,
    _dirs: [TempDir; 2],
}

async fn fixture() -> Fixture {
    let net = TestNet::default();
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let leader = Store::open(dirs[0].path(), 1, default_config(), net.factory(1))
        .await
        .unwrap();
    net.register(1, leader.raft().clone());
    leader
        .initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    leader
        .raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    let learner = Store::open(dirs[1].path(), 2, default_config(), net.factory(2))
        .await
        .unwrap();
    net.register(2, learner.raft().clone());
    leader
        .raft()
        .add_learner(2, Node::default(), true)
        .await
        .unwrap();
    let policy = serde_json::to_vec(&policy_of(BOOT_LOG)).unwrap();
    leader
        .put(keys::boot_policy().unwrap(), policy, Precondition::None)
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    let member = |node: &str, k: u8| torngat_members::NewMember {
        node: n(node),
        kind: MemberKind::Controller,
        address: Some(std::net::SocketAddr::from(([192, 0, 2, k], 7445))),
        spki_sha256: format!("{k:02x}").repeat(32),
    };
    torngat_members::init_first(&leader, member("c1", 1), now)
        .await
        .unwrap();
    let id = torngat_members::create(&leader, &member("c2", 2), now)
        .await
        .unwrap();
    assert_eq!(id, 2);
    torngat_members::set_state(
        &leader,
        2,
        &[MemberState::Adding],
        MemberState::Learner,
        now,
    )
    .await
    .unwrap();
    let ak = Arc::new(SoftAk::new());
    enroll(&leader, KeyStorage::Tpm, &ak).await;
    let ca = Arc::new(Ca::generate().unwrap());
    let platform = Arc::new(torngat_keys::PlatformKey::generate().unwrap());
    let ctl = Controller::new(leader, platform.clone()).with_ca(ca.clone());
    // Caught up: the learner applied the leader's last entry.
    let (last, _, _) = ctl.store.progress();
    caught_up(&ctl.store, last).await;
    Fixture {
        ctl,
        learner,
        ca,
        platform,
        ak,
        _dirs: dirs,
    }
}

/// Waits until the leader's metrics show member 2 matched `index`.
async fn caught_up(leader: &Store, index: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let g = leader.group();
        if g.followers.get(&2).and_then(|(m, _)| *m) >= Some(index) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "never caught up");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Records `c2`'s identity: its key held as `storage`, with `ak` as its attestation key.
async fn enroll(store: &Store, storage: KeyStorage, ak: &SoftAk) {
    let now = OffsetDateTime::now_utc();
    let ident = NodeIdentity {
        spki_sha256: "02".repeat(32),
        key_storage: storage,
        issue_time: now,
        not_after: now + time::Duration::days(365),
        ek_sha256: None,
        renewal_token: None,
        ak_sha256: Some(torngat_attest::boot::ak_sha256(ak.public())),
    };
    store
        .put(
            keys::node_identity(&c2()).unwrap(),
            serde_json::to_vec(&ident).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

/// `c2` with a quote of `ak` over the nonce it is sent.
fn quoting(ak: Arc<SoftAk>) -> impl Fn(Vec<u8>) -> Option<node_answer::Answer> + Send + 'static {
    move |nonce| {
        let p = ak.prove(&nonce, BOOT_LOG);
        Some(node_answer::Answer::BootQuote(BootQuote {
            quote: p.quote,
            signature: p.signature,
            pcr7: p.pcr7.to_vec(),
            pcr11: p.pcr11.to_vec(),
            event_log: BOOT_LOG.to_vec(),
            ak_public: ak.public().to_vec(),
        }))
    }
}

/// Plays `c2` on its `Requests` link: at each boot proof request, `before` runs first (what changes
/// while the proof is in flight), then `answer` answers it. The number of requests it got.
fn serve<F, Fut>(
    ctl: &Controller,
    before: F,
    answer: impl Fn(Vec<u8>) -> Option<node_answer::Answer> + Send + 'static,
) -> Arc<AtomicUsize>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let asked = Arc::new(AtomicUsize::new(0));
    let (opened, mut rx) = ctl.links.open(&c2());
    let count = asked.clone();
    tokio::spawn(async move {
        while let Some(r) = rx.recv().await {
            let Some(node_request::Request::ProveBoot(p)) = r.request else {
                continue;
            };
            count.fetch_add(1, Ordering::SeqCst);
            before().await;
            if let Some(a) = answer(p.nonce) {
                opened.answer(NodeAnswer {
                    id: r.id,
                    answer: Some(a),
                });
            }
        }
    });
    asked
}

/// `c2` answering with a passing proof, nothing changed meanwhile.
fn serve_well(f: &Fixture) -> Arc<AtomicUsize> {
    serve(&f.ctl, || async {}, quoting(f.ak.clone()))
}

/// A call as the service makes it for `c2`, with a limiter of its own (a fresh minute).
async fn pull(ctl: &Controller) -> Result<ControllerSecrets, Status> {
    give(ctl, &RenewalLimit::default(), &c2()).await
}

/// `c2`'s record now.
async fn record(store: &Store) -> torngat_members::Record {
    let m = torngat_members::read(store).await.unwrap();
    m.records()
        .find(|(id, _)| *id == 2)
        .map(|(_, r)| r.clone())
        .unwrap()
}

/// The call was refused with `refusal`.
fn refused(got: Result<ControllerSecrets, Status>, refusal: Refusal) {
    let s = got.expect_err("refused");
    let want = refusal.status();
    assert_eq!((s.code(), s.message()), (want.code(), want.message()));
}

/// The record was not marked: the keys were not given.
async fn unmarked(f: &Fixture) {
    assert_eq!(record(&f.ctl.store).await.keys_sent, None);
}

/// The keys given are the leader's own: the CA's key for its certificate, the platform key.
fn check_given(f: &Fixture, mut s: ControllerSecrets) {
    let ca_key = std::mem::take(&mut s.ca_key_pem);
    let platform = std::mem::take(&mut s.platform_key);
    let ca = Ca::from_pem(f.ca.cert_pem(), std::str::from_utf8(&ca_key).unwrap()).unwrap();
    assert_eq!(ca.hash(), f.ca.hash());
    let key = torngat_keys::PlatformKey::decode(std::str::from_utf8(&platform).unwrap()).unwrap();
    assert_eq!(key.id(), f.platform.id());
}

/// Refused with `refusal` once `change` is made, nothing marked, and the node asked for no proof
/// (`before_proof`) or for one; then, with `undo` made, given.
async fn refused_then_given<C, CF, U, UF>(
    f: &Fixture,
    change: C,
    refusal: Refusal,
    before_proof: bool,
    undo: U,
) where
    C: FnOnce() -> CF,
    CF: Future<Output = ()>,
    U: FnOnce() -> UF,
    UF: Future<Output = ()>,
{
    let asked = serve_well(f);
    change().await;
    refused(pull(&f.ctl).await, refusal);
    unmarked(f).await;
    assert_eq!(asked.load(Ordering::SeqCst), usize::from(!before_proof));
    undo().await;
    check_given(f, pull(&f.ctl).await.unwrap());
}

/// Rewrites `c2`'s record with `change`.
async fn edit_record(store: &Store, change: impl FnOnce(&mut torngat_members::Record)) {
    let key = torngat_members::record_key(2).unwrap();
    let v = store.get(&key).await.unwrap().unwrap();
    let mut r = torngat_members::decode(&v.value).unwrap();
    change(&mut r);
    store
        .put(
            key,
            torngat_members::encode(&r).unwrap(),
            Precondition::Revision(v.revision),
        )
        .await
        .unwrap();
}

/// Given: the keys are the leader's, the record is marked before the answer, the node was asked
/// for one proof. A second pull is refused before any proof. Nothing votes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_given_once_to_a_controller_that_learns_and_proves_its_boot() {
    let f = fixture().await;
    let asked = serve_well(&f);
    check_given(&f, pull(&f.ctl).await.unwrap());
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let r = record(&f.ctl.store).await;
    assert!(r.keys_sent.is_some());
    assert_eq!(r.state, MemberState::Learner);
    // Check 7: a second pull, refused before any proof.
    refused(pull(&f.ctl).await, Refusal::AlreadyGiven);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(
        f.ctl.store.group().voters,
        std::collections::BTreeSet::from([1])
    );
}

/// Check 2: one attempt a minute per node, counted before anything else (refused or not, and
/// before any proof): the second attempt within the minute asks the node nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_asked_for_at_most_once_a_minute() {
    let f = fixture().await;
    let asked = serve_well(&f);
    let limit = RenewalLimit::default();
    f.ctl.store.refuse_confirmations(true);
    refused(give(&f.ctl, &limit, &c2()).await, Refusal::NotLeader);
    f.ctl.store.refuse_confirmations(false);
    refused(give(&f.ctl, &limit, &c2()).await, Refusal::TooSoon);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    unmarked(&f).await;
    // Another node's attempts are its own; a minute later, this one may ask again.
    assert!(limit.allow(&n("c3"), std::time::Instant::now()));
    let later = std::time::Instant::now() + crate::service::RENEWAL_INTERVAL;
    assert!(limit.allow(&c2(), later));
    check_given(&f, pull(&f.ctl).await.unwrap());
}

/// Check 3: on a replica that does not lead (the learner's), refused; on the leader whose first
/// confirmation fails, refused before the proof; with it back, given.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_given_only_by_the_confirmed_leader() {
    let f = fixture().await;
    let follower = Controller::new(f.learner.clone(), f.platform.clone()).with_ca(f.ca.clone());
    serve(&follower, || async {}, quoting(f.ak.clone()));
    refused(pull(&follower).await, Refusal::NotLeader);
    let store = f.ctl.store.clone();
    let again = store.clone();
    refused_then_given(
        &f,
        || async move { store.refuse_confirmations(true) },
        Refusal::NotLeader,
        true,
        || async move { again.refuse_confirmations(false) },
    )
    .await;
}

/// Check 9's confirmation: the leader deposed while the proof was in flight (its confirmation
/// after the proof fails): refused, nothing marked. The next leader (here the same replica, its
/// confirmation back) gives them: a leader change before the mark leaves nothing to undo.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_deposed_during_the_proof_gives_nothing_and_the_next_one_gives_them() {
    let f = fixture().await;
    let store = f.ctl.store.clone();
    let asked = serve(
        &f.ctl,
        move || {
            store.refuse_confirmations(true);
            async {}
        },
        quoting(f.ak.clone()),
    );
    refused(pull(&f.ctl).await, Refusal::NotLeader);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    unmarked(&f).await;
    f.ctl.store.refuse_confirmations(false);
    serve_well(&f);
    check_given(&f, pull(&f.ctl).await.unwrap());
}

/// A leader that marked the record and stopped before it sent (or whose answer was lost): the
/// next leader refuses a second pull, and the record stays a learner (the role is taken away and
/// given again: a new record). The ready pass leaves it as it is while its node reports nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_that_stopped_after_the_mark_leaves_a_record_that_cannot_pull_again() {
    let f = fixture().await;
    let asked = serve_well(&f);
    let cleared = clear(&f.ctl, &c2()).await.unwrap();
    assert_eq!(cleared, Cleared { id: 2 });
    torngat_members::mark_keys_sent(&f.ctl.store, 2, OffsetDateTime::now_utc())
        .await
        .unwrap();
    // The next leader.
    refused(pull(&f.ctl).await, Refusal::AlreadyGiven);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(
        ready_once(&f.ctl, OffsetDateTime::now_utc()).await.unwrap(),
        Vec::<NodeId>::new()
    );
    assert_eq!(record(&f.ctl.store).await.state, MemberState::Learner);
}

/// Check 4, the record: a standby's (`learner`), a controller's that is `adding` or `ready`,
/// another node's name (no record), member 1 itself (a voter), and a removed one: each refused
/// before any proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_go_only_to_a_controller_record_that_is_a_learner() {
    let f = fixture().await;
    let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
    refused_then_given(
        &f,
        || async move { edit_record(&s1, |r| r.kind = MemberKind::NonVoting).await },
        Refusal::NotController,
        true,
        || async move { edit_record(&s2, |r| r.kind = MemberKind::Controller).await },
    )
    .await;
    for (state, name) in [
        (MemberState::Adding, "adding"),
        (MemberState::Ready, "ready"),
    ] {
        let f = fixture().await;
        let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
        refused_then_given(
            &f,
            || async move { edit_record(&s1, |r| r.state = state).await },
            Refusal::NotLearner(name),
            true,
            || async move { edit_record(&s2, |r| r.state = MemberState::Learner).await },
        )
        .await;
    }
    let f = fixture().await;
    serve_well(&f);
    refused(
        give(&f.ctl, &RenewalLimit::default(), &n("c9")).await,
        Refusal::NotMember,
    );
    refused(
        give(&f.ctl, &RenewalLimit::default(), &n("c1")).await,
        Refusal::NotLearner("voter"),
    );
    for (from, to) in [
        (MemberState::Learner, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(&f.ctl.store, 2, &[from], to, OffsetDateTime::now_utc())
            .await
            .unwrap();
    }
    refused(pull(&f.ctl).await, Refusal::NotMember);
}

/// Check 4, caught up: a learner whose replica stopped while the leader went on (more than
/// [`CAUGHT_UP`] entries behind, as the leader's own metrics say) is refused before the proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_go_only_to_a_learner_that_caught_up() {
    let f = fixture().await;
    let asked = serve_well(&f);
    f.learner.shutdown().await.unwrap();
    for i in 0..(CAUGHT_UP + 8) {
        f.ctl
            .store
            .put(
                torngat_store::Key::new("compute", ["k", &i.to_string()]).unwrap(),
                b"v".to_vec(),
                Precondition::None,
            )
            .await
            .unwrap();
    }
    refused(pull(&f.ctl).await, Refusal::Behind);
    unmarked(&f).await;
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

/// Check 5: a node key held in a file (whatever the cluster's TPM setting): refused before the
/// proof; held in its TPM again, given.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_go_only_to_a_node_whose_key_is_in_its_tpm() {
    let f = fixture().await;
    let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
    let (a1, a2) = (f.ak.clone(), f.ak.clone());
    refused_then_given(
        &f,
        || async move { enroll(&s1, KeyStorage::File, &a1).await },
        Refusal::FileKey,
        true,
        || async move { enroll(&s2, KeyStorage::Tpm, &a2).await },
    )
    .await;
}

/// Writes the cluster's boot setting: the one `BOOT_LOG` passes, required, with `empty` cleared.
async fn boot_setting(store: &Store, empty: &str) {
    let mut p = policy_of(BOOT_LOG);
    p.required = true;
    match empty {
        "boot" => p.boot.clear(),
        "db" => p.db.clear(),
        _ => {}
    }
    let v = serde_json::to_vec(&p).unwrap();
    store
        .put(keys::boot_policy().unwrap(), v, Precondition::None)
        .await
        .unwrap();
}

/// Check 6: a boot setting whose boot or db list is empty (or no setting), whatever `required`
/// says: refused before the proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_given_only_while_the_boot_lists_name_certificates() {
    for empty in ["boot", "db"] {
        let f = fixture().await;
        let (s1, s2) = (f.ctl.store.clone(), f.ctl.store.clone());
        refused_then_given(
            &f,
            || async move { boot_setting(&s1, empty).await },
            Refusal::NoBootLists,
            true,
            || async move { boot_setting(&s2, "").await },
        )
        .await;
    }
    let f = fixture().await;
    serve_well(&f);
    f.ctl
        .store
        .delete(keys::boot_policy().unwrap(), Precondition::None)
        .await
        .unwrap();
    refused(pull(&f.ctl).await, Refusal::NoBootLists);
}

/// Check 8: only a passed proof of this call counts. A quote by another attestation key, a node
/// that answers it cannot (an earlier release, a TPM error) and one not connected are refused, each
/// with its reason, whatever the stored record of an earlier check says (a passed one here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_given_only_after_a_proof_of_the_boot_passes_now() {
    let f = fixture().await;
    serve_well(&f);
    let earlier = boot::prove_boot(&f.ctl, &c2()).await.unwrap();
    assert_eq!(earlier.result, BootResult::Passed);
    serve(&f.ctl, || async {}, quoting(Arc::new(SoftAk::new())));
    refused(
        pull(&f.ctl).await,
        Refusal::Proof(BootReason::AttestationKey.describe().into()),
    );
    serve(
        &f.ctl,
        || async {},
        |_| Some(node_answer::Answer::Failed(Failed {})),
    );
    refused(
        pull(&f.ctl).await,
        Refusal::Proof(BootReason::NotAnswered.describe().into()),
    );
    // Not connected: its link closed.
    drop(f.ctl.links.open(&c2()));
    refused(
        pull(&f.ctl).await,
        Refusal::Proof(BootReason::NotConnected.describe().into()),
    );
    unmarked(&f).await;
    serve_well(&f);
    check_given(&f, pull(&f.ctl).await.unwrap());
}

/// Check 8: a node that does not answer the proof within its time is refused (no answer is no
/// proof).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_without_an_answer_is_refused() {
    let f = fixture().await;
    let asked = serve(&f.ctl, || async {}, |_| None);
    refused(
        pull(&f.ctl).await,
        Refusal::Proof(BootReason::TimedOut.describe().into()),
    );
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    unmarked(&f).await;
}

/// Check 9, the identity: another key recorded while the proof was in flight (as a renewal for
/// another key or a join again would record it): refused after the proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_not_given_when_the_identity_changed_during_the_proof() {
    let f = fixture().await;
    let store = f.ctl.store.clone();
    let asked = serve(
        &f.ctl,
        move || {
            let store = store.clone();
            async move {
                let key = keys::node_identity(&c2()).unwrap();
                let v = store.get(&key).await.unwrap().unwrap();
                let mut i: NodeIdentity = serde_json::from_slice(&v.value).unwrap();
                i.spki_sha256 = "ee".repeat(32);
                store
                    .put(key, serde_json::to_vec(&i).unwrap(), Precondition::None)
                    .await
                    .unwrap();
            }
        },
        quoting(f.ak.clone()),
    );
    refused(pull(&f.ctl).await, Refusal::IdentityChanged);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    unmarked(&f).await;
}

/// Check 9, the connection: the node's `Requests` stream replaced while the proof was in flight
/// (the proof answered on the old one): refused after the proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_are_not_given_when_the_connection_changed_during_the_proof() {
    let f = fixture().await;
    let links = f.ctl.links.clone();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let keep = kept.clone();
    let asked = serve(
        &f.ctl,
        move || {
            keep.lock().unwrap().push(links.open(&c2()));
            async {}
        },
        quoting(f.ak.clone()),
    );
    refused(pull(&f.ctl).await, Refusal::ConnectionChanged);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    unmarked(&f).await;
    drop(kept);
}

/// The record given the keys between the checks and the mark (by another call): the mark is
/// refused and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mark_is_refused_for_a_record_given_meanwhile() {
    let f = fixture().await;
    serve_well(&f);
    let cleared = clear(&f.ctl, &c2()).await.unwrap();
    torngat_members::mark_keys_sent(&f.ctl.store, 2, OffsetDateTime::now_utc())
        .await
        .unwrap();
    match send(&f.ctl, cleared).await {
        Err(NotGiven::Refused(r)) => assert_eq!(r, Refusal::AlreadyGiven),
        other => panic!("{:?}", other.map(|_| "given")),
    }
}

/// The base64 of `b` (standard alphabet, padded), as a PEM body or an encoder would show it.
fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(A[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The keys never show: the message's `Debug`, every refusal's text and status, the step errors,
/// and the `Debug` of the CA and the platform key hold none of their bytes, in hex, in base64 or
/// as a list of numbers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_keys_never_show_in_debug_or_errors() {
    let f = fixture().await;
    serve_well(&f);
    let given = pull(&f.ctl).await.unwrap();
    let ca_key = given.ca_key_pem.clone();
    let platform = given.platform_key.clone();
    let key = torngat_keys::PlatformKey::decode(std::str::from_utf8(&platform).unwrap()).unwrap();
    let body: String = std::str::from_utf8(&ca_key)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    assert!(body.len() > 40, "a PEM body");
    let mut needles = vec![
        String::from_utf8(platform.clone()).unwrap(),
        torngat_pki::hex(key.key().expose()),
        base64(key.key().expose()),
        format!("{:?}", key.key().expose()),
        format!("{:?}", &platform[..8]),
        format!("{:?}", &ca_key[..8]),
        base64(&ca_key),
    ];
    // Pieces of the PEM body (base64 of the key's DER).
    needles.extend(
        body.as_bytes()
            .chunks(24)
            .map(|c| String::from_utf8(c.to_vec()).unwrap()),
    );
    let mut shown = vec![format!("{given:?}"), format!("{given:#?}")];
    for r in [
        Refusal::TooSoon,
        Refusal::NotLeader,
        Refusal::NotMember,
        Refusal::NotController,
        Refusal::NotLearner("ready"),
        Refusal::Behind,
        Refusal::FileKey,
        Refusal::NoBootLists,
        Refusal::AlreadyGiven,
        Refusal::Proof("x".into()),
        Refusal::IdentityChanged,
        Refusal::ConnectionChanged,
        Refusal::RecordChanged,
    ] {
        shown.push(format!("{r} {r:?} {:?}", r.status()));
        shown.push(format!("{:?}", NotGiven::Refused(r)));
    }
    shown.push(format!("{:?}", pull(&f.ctl).await.map(|_| ())));
    shown.push(ReadyError::Member(MemberError::KeysSent(2)).to_string());
    shown.push(format!("{:?} {:?}", f.ca, f.platform));
    assert_eq!(format!("{given:?}"), "ControllerSecrets(<redacted>)");
    for s in &shown {
        for needle in &needles {
            assert!(!s.contains(needle.as_str()), "{needle:?} in {s:?}");
        }
    }
}

/// The ready pass: a controller learner that was given the keys and whose node reports the
/// leader's own ids is `ready`; one that reports other ids, none, or was never given them stays
/// `learner`; only the confirmed leader marks it. Nothing votes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_that_reports_the_leaders_ids_is_ready() {
    let f = fixture().await;
    let s = f.ctl.store.clone();
    crate::service::create_first_node(
        &s,
        &c2(),
        std::collections::BTreeSet::from([torngat_api::node::Role::Controller]),
    )
    .await
    .unwrap();
    let report = |ids: Option<ControllerKeys>| {
        let s = s.clone();
        async move {
            let k = keys::node(&c2()).unwrap();
            let v = s.get(&k).await.unwrap().unwrap();
            let mut node: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
            node.status.controller_keys = ids;
            s.put(k, serde_json::to_vec(&node).unwrap(), Precondition::None)
                .await
                .unwrap();
        }
    };
    let own = own_ids(&f.ctl).unwrap();
    assert_eq!(own.platform_key_id, f.platform.id());
    let now = OffsetDateTime::now_utc();
    // Reports the leader's ids, never given them: stays.
    report(Some(own.clone())).await;
    assert_eq!(ready_once(&f.ctl, now).await.unwrap(), Vec::<NodeId>::new());
    serve_well(&f);
    pull(&f.ctl).await.unwrap();
    // Given, reporting none or other ids: stays.
    report(None).await;
    assert_eq!(ready_once(&f.ctl, now).await.unwrap(), Vec::<NodeId>::new());
    report(Some(ControllerKeys {
        platform_key_id: "00".repeat(16),
        ..own.clone()
    }))
    .await;
    assert_eq!(ready_once(&f.ctl, now).await.unwrap(), Vec::<NodeId>::new());
    // Its own: ready, once, by the confirmed leader only; still not a voter.
    report(Some(own)).await;
    s.refuse_confirmations(true);
    assert!(ready_once(&f.ctl, now).await.is_err(), "leader only");
    assert_eq!(record(&s).await.state, MemberState::Learner);
    s.refuse_confirmations(false);
    assert_eq!(ready_once(&f.ctl, now).await.unwrap(), vec![2]);
    assert_eq!(ready_once(&f.ctl, now).await.unwrap(), Vec::<NodeId>::new());
    assert_eq!(record(&s).await.state, MemberState::Ready);
    assert_eq!(s.group().voters, std::collections::BTreeSet::from([1]));
}
