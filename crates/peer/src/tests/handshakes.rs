//! The peer listener's handshakes (#205 205-C): whose places each takes (Q476 b), and the blocking
//! thread each runs on (Q469 b), with a key that sleeps while it signs ([`Slow`]) in place of a
//! TPM's. A signature sleeps until its test lets it end, so no test measures how long one takes.

use std::time::Instant;

use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use torngat_proto::peer::v1::snapshot_client::SnapshotClient;

use super::cluster::form_three;
use super::places::voter_solo;
use super::sockets::{authorized, closed, connect_from, dial, get, peer_config, solo, until};
use super::*;
use crate::MAX_HANDSHAKES_SHARED;
use crate::MAX_HANDSHAKES_SHARED_PER_ADDRESS;
use crate::auth::{Refusal, Source};

/// Longer than any test here takes: no handshake ends at its timeout.
const NEVER: Limits = Limits {
    handshake_timeout: Duration::from_secs(120),
    ..Limits::DEFAULT
};

/// Member `id`'s handshake with member `to`'s listener, from its own address, in a task: a full
/// one, in which the listener signs.
fn handshake(
    c: &Cluster,
    id: NodeId,
    to: NodeId,
) -> JoinHandle<std::io::Result<TlsStream<TcpStream>>> {
    let tls = tokio_rustls::TlsConnector::from(peer_config(c, id, to));
    let name = torngat_pki::member::peer_dns_name(&c.creds[&to].node);
    let address = c.record(to).address;
    tokio::spawn(async move {
        let tcp = connect_from(id as u8, address).await;
        let name = rustls::pki_types::ServerName::try_from(name).unwrap();
        tls.connect(name, tcp).await
    })
}

/// A read index of member `id` to member 1 on new connections, until one is authorized.
async fn gets_through(c: &Cluster, id: NodeId) {
    hears(c, id, "not the leader").await;
}

/// A read index of member `id` to member 1 on new connections, until one is answered `want`.
async fn hears(c: &Cluster, id: NodeId, want: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let config = peer_config(c, id, 1);
    loop {
        let ch = dial(c, &config, 1, id as u8);
        match ask_read_index(ch, envelope(&c.uid, id, 1)).await {
            Err(s) if s.message() == want => return,
            r => assert!(Instant::now() < deadline, "{r:?}"),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `n` silent connections to member 1 from member `source`'s address, none closed.
async fn silent(c: &Cluster, source: u8, n: usize) -> Vec<TcpStream> {
    let shed = get(&c.stats(1).shed);
    let mut held = Vec::new();
    for _ in 0..n {
        held.push(connect_from(source, c.record(1).address).await);
    }
    for s in &mut held {
        assert!(
            !closed(s, Duration::from_millis(100)).await,
            "from {source}"
        );
    }
    assert_eq!(get(&c.stats(1).shed), shed);
    held
}

/// Whether one more connection from member `source`'s address is closed at once, for want of a
/// place.
async fn shed(c: &Cluster, source: u8) -> bool {
    let before = get(&c.stats(1).shed);
    let mut one = connect_from(source, c.record(1).address).await;
    closed(&mut one, Duration::from_secs(2)).await && get(&c.stats(1).shed) == before + 1
}

/// Four handshakes asleep in their signatures hold none of the runtime's workers (it has one): a
/// call on an established connection is answered meanwhile, and the four end once signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_slow_signature_does_not_hold_the_listeners_runtime() {
    let c = solo(NEVER).await;
    let open = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    authorized(ask_read_index(open.clone(), envelope(&c.uid, 2, 1)).await);
    let held = c.slow.hold();
    let four: Vec<_> = (0..4).map(|_| handshake(&c, 3, 1)).collect();
    until("four signatures asleep at once", || c.slow.signing() == 4).await;
    authorized(ask_read_index(open, envelope(&c.uid, 2, 1)).await);
    assert_eq!(c.slow.signing(), 4, "answered while they slept");
    drop(held);
    for h in four {
        h.await.unwrap().unwrap();
    }
    until("all counted", || get(&c.stats(1).full_handshakes) == 5).await;
}

/// The leader stops while every handshake with the two others sleeps in its signature (eight, on
/// a runtime of two workers): they elect one of them, on the connections they have.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_election_ends_while_signatures_sleep() {
    let mut c = Cluster::new();
    c.limits = NEVER;
    form_three(&mut c).await;
    let leader = leader_of(&[c.store(1), c.store(2), c.store(3)], None).await;
    let rest: Vec<NodeId> = (1..=3).filter(|id| *id != leader).collect();
    // The connections they vote on: a dialer keeps one per member.
    for (from, to) in [(rest[0], rest[1]), (rest[1], rest[0])] {
        let ch = c.nodes[&from].dialer.channel(to).unwrap();
        authorized(ask_read_index(ch, envelope(&c.uid, from, to)).await);
    }
    let held = c.slow.hold();
    let asleep: Vec<_> = rest
        .iter()
        .flat_map(|to| [*to; 4])
        .map(|to| handshake(&c, leader, to))
        .collect();
    until("eight signatures asleep at once", || c.slow.signing() >= 8).await;
    c.nodes.get_mut(&leader).unwrap().stop().await;
    let left: Vec<&Store> = rest.iter().map(|id| c.store(*id)).collect();
    leader_of(&left, Some(leader)).await;
    assert!(c.slow.signing() >= 8, "elected while they slept");
    drop((held, asleep));
    c.stop_all().await;
}

/// A member that takes the connection at once and needs two seconds for its part of the handshake (a
/// busy node) is reached by its first call: [`crate::CONNECT_TIMEOUT`] is of the TCP connection
/// alone (fails first: it ended the handshake too, and the next one began anew, #139).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_with_a_slow_handshake_is_reached() {
    let mut c = solo(NEVER).await;
    let ch = c.dialer(2).channel(1).unwrap();
    let held = c.slow.hold();
    let asked = tokio::spawn(ask_read_index(ch, envelope(&c.uid, 2, 1)));
    until("its signature asleep", || c.slow.signing() == 1).await;
    tokio::time::sleep(2 * crate::CONNECT_TIMEOUT).await;
    drop(held);
    authorized(asked.await.unwrap());
    assert_eq!(get(&c.stats(1).full_handshakes), 1, "more than one try");
}

/// A member that takes connections and says nothing is given up at [`crate::HANDSHAKE_TIMEOUT`], by
/// a call without a limit of its own too (a snapshot's).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_member_is_given_up() {
    let mut c = Cluster::new();
    for id in 1..=2 {
        c.add(id, Kind::Controller).await;
    }
    let _silent = c.take_listener(1);
    let ch = c.dialer(2).channel(1).unwrap();
    let asked = ask_read_index(ch, envelope(&c.uid, 2, 1));
    let most = crate::CONNECT_TIMEOUT + crate::HANDSHAKE_TIMEOUT + Duration::from_secs(10);
    let r = tokio::time::timeout(most, asked).await;
    r.expect("never given up").unwrap_err();
}

/// Calls given up while a connection is made do not pile up in memory (fails first: they were kept
/// until the handshake's end, #139), and a call made behind them is answered once it is up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_given_up_during_a_handshake_are_not_kept() {
    let mut c = solo(NEVER).await;
    let ch = c.dialer(2).channel(1).unwrap();
    let held = c.slow.hold();
    let message = Arc::new(());
    for _ in 0..20 {
        let kept = message.clone();
        let chunks = std::iter::from_fn(move || {
            let _ = &kept;
            None
        });
        let mut client = SnapshotClient::new(ch.clone());
        let call = client.install_snapshot(tokio_stream::iter(chunks));
        let r = tokio::time::timeout(Duration::from_millis(20), call).await;
        assert!(r.is_err(), "answered");
    }
    until("its signature asleep", || c.slow.signing() == 1).await;
    let kept = Arc::strong_count(&message) - 1;
    assert!(kept <= crate::MAX_CALLS_QUEUED + 1, "{kept} kept");
    let asked = tokio::spawn(ask_read_index(ch, envelope(&c.uid, 2, 1)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(held);
    authorized(asked.await.unwrap());
    until("none kept", || Arc::strong_count(&message) == 1).await;
}

/// One voter of three takes connections and says nothing. While the leader's connection to it
/// waits, the two others elect one of them and take a write, and the silent one is taken out: no
/// call of Raft waits for that connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_voter_holds_back_no_election_and_no_change() {
    let mut c = Cluster::new();
    form_three(&mut c).await;
    let leader = leader_of(&[c.store(1), c.store(2), c.store(3)], None).await;
    let rest: Vec<NodeId> = (1..=3).filter(|id| *id != leader).collect();
    let (next, quiet) = (rest[0], rest[1]);
    c.nodes.get_mut(&quiet).unwrap().stop().await;
    let silent = tokio::net::TcpListener::bind(c.record(quiet).address)
        .await
        .unwrap();
    let (waits, _) = tokio::time::timeout(Duration::from_secs(10), silent.accept())
        .await
        .expect("the leader calls it")
        .unwrap();
    let since = Instant::now();
    let s = c.store(leader);
    s.transfer_leader(next, crate::HANDSHAKE_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(leader_of(&[s, c.store(next)], None).await, next);
    // Openraft takes a change only from a leader that a majority has answered.
    c.store(next).confirm_leader().await.unwrap();
    let raft = c.store(next).raft();
    raft.change_membership([leader, next], false).await.unwrap();
    // A call that waited for the connection would need about `HANDSHAKE_TIMEOUT` (10 s).
    let took = since.elapsed();
    assert!(took < Duration::from_secs(8), "{took:?}");
    drop((waits, silent));
    c.stop_all().await;
}

/// A signature that outlasts its handshake's timeout keeps its place, as it keeps its thread: no
/// more threads than places. Once it returns, the handshake ends, timed out unless its client's part
/// was there at once, and the place is given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signature_that_hangs_keeps_its_place_until_it_returns() {
    let limits = Limits {
        handshake_timeout: Duration::from_secs(1),
        ..Limits::DEFAULT
    };
    let c = solo(limits).await;
    let held = c.slow.hold();
    let _four: Vec<_> = (0..4).map(|_| handshake(&c, 2, 1)).collect();
    until("four signatures asleep", || c.slow.signing() == 4).await;
    // Past their timeout.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(shed(&c, 2).await, "a place given back before its thread");
    assert_eq!(c.slow.signing(), 4);
    drop(held);
    let stats = c.stats(1);
    until("the four ended", || {
        get(&stats.handshakes_timed_out) + get(&stats.full_handshakes) == 4
    })
    .await;
    gets_through(&c, 2).await;
}

/// A handshake's timeout runs from its connection, not from when a thread is free for it: with the
/// runtime's one blocking thread taken for longer than the timeout, a handshake ends as soon as it
/// is its turn, and the key signs nothing for one whose client has sent its part.
#[test]
fn a_handshake_s_timeout_runs_while_it_waits_for_a_thread() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let timeout = Duration::from_secs(4);
        let mut c = Cluster::new();
        c.limits.handshake_timeout = timeout;
        for id in 1..=3 {
            c.add(id, Kind::Controller).await;
        }
        let (cert, signed) = c.creds[&1].counting_cert(&c.ca);
        c.start_with_cert(1, None, cert).await;
        let (free, taken) = std::sync::mpsc::channel::<()>();
        let (on, started) = tokio::sync::oneshot::channel();
        let thread = tokio::task::spawn_blocking(move || {
            let _ = on.send(());
            let _ = taken.recv_timeout(Duration::from_secs(30));
        });
        started.await.unwrap();
        let mut waits = connect_from(2, c.record(1).address).await;
        let spoke = handshake(&c, 3, 1);
        tokio::time::sleep(timeout + Duration::from_millis(200)).await;
        assert_eq!(get(&c.stats(1).handshakes_timed_out), 0, "it had a thread");
        free.send(()).unwrap();
        let freed = Instant::now();
        assert!(closed(&mut waits, Duration::from_secs(10)).await);
        assert!(freed.elapsed() < timeout, "{:?}", freed.elapsed());
        assert!(spoke.await.unwrap().is_err());
        assert_eq!(get(&c.stats(1).handshakes_timed_out), 2);
        assert_eq!(signed.load(Ordering::SeqCst), 0, "signed past its deadline");
        thread.await.unwrap();
    });
}

/// The listener's stop waits for no handshake: one asleep in its signature goes on, and a silent
/// one is closed at once, its thread ended, not at its timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_waits_for_no_handshake_and_closes_the_silent_ones() {
    let mut c = solo(NEVER).await;
    let held = c.slow.hold();
    let mut quiet = silent(&c, 2, 1).await;
    let _asleep = handshake(&c, 3, 1);
    until("a signature asleep", || c.slow.signing() == 1).await;
    let n = c.nodes.get_mut(&1).unwrap();
    n.stop.take().unwrap().send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), n.task.take().unwrap())
        .await
        .expect("the stop waits for a handshake")
        .unwrap();
    assert!(closed(&mut quiet[0], Duration::from_secs(10)).await);
    assert_eq!(c.slow.signing(), 1, "still asleep");
    drop(held);
}

/// Q476 b: with every place of four other members' addresses and of the former members' taken, a
/// member still connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_other_address_keeps_a_member_from_connecting() {
    let mut c = voter_solo(NEVER).await;
    for id in 4..=8 {
        c.add(id, Kind::Controller).await;
    }
    for former in [7, 8] {
        c.change(former, |m| m.removed = true);
    }
    let mut held = Vec::new();
    for (source, n) in [(3, 4), (4, 4), (5, 4), (6, 4), (7, 2), (8, 2)] {
        held.extend(silent(&c, source, n).await);
        assert!(shed(&c, source).await, "{source}");
    }
    gets_through(&c, 2).await;
}

/// Introduces a leader, member 9, which has no record here.
fn introduce(c: &Cluster) {
    let introduced = Cred::new(&c.ca, "m9", OffsetDateTime::now_utc());
    c.introductions.hold(
        Member {
            id: 9,
            node: introduced.node.clone(),
            address: SocketAddr::new(c.ip(9), 7445),
            spki_sha256: introduced.spki(),
            ..c.record(3)
        },
        Instant::now(),
    );
}

/// Q476 b: former members' addresses and an introduced leader's share their places: once these are
/// taken, all are closed to more, also those that hold one alone. A current member's address takes
/// none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn former_and_introduced_addresses_share_their_places() {
    let mut c = voter_solo(NEVER).await;
    c.add(4, Kind::Controller).await;
    introduce(&c);
    for former in [2, 3] {
        c.change(former, |m| m.removed = true);
    }
    let mut held = silent(&c, 2, 2).await;
    held.extend(silent(&c, 3, 1).await);
    held.extend(silent(&c, 9, 1).await);
    assert!(shed(&c, 9).await, "the introduced leader's");
    assert!(shed(&c, 3).await, "a former member's");
    held.extend(silent(&c, 4, 4).await);
}

/// One address holds at most [`MAX_HANDSHAKES_SHARED_PER_ADDRESS`] of the shared places: a host at
/// a former member's leaves the others to an introduced leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_address_takes_only_its_part_of_the_shared_places() {
    let c = voter_solo(NEVER).await;
    introduce(&c);
    c.change(2, |m| m.removed = true);
    let mut held = silent(&c, 2, MAX_HANDSHAKES_SHARED_PER_ADDRESS).await;
    assert!(shed(&c, 2).await);
    held.extend(silent(&c, 9, MAX_HANDSHAKES_SHARED_PER_ADDRESS).await);
}

/// The shared places are given back when their handshakes end, failed or done: two former members
/// hear their refusal, each on more new connections than it may hold places.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_place_is_given_back() {
    let c = voter_solo(NEVER).await;
    for former in [2, 3] {
        c.change(former, |m| m.removed = true);
    }
    let held = [silent(&c, 2, 2).await, silent(&c, 3, 2).await];
    assert!(shed(&c, 2).await && shed(&c, 3).await);
    drop(held);
    let removed = Refusal::Removed.to_string();
    for _ in 0..=MAX_HANDSHAKES_SHARED {
        hears(&c, 2, &removed).await;
        hears(&c, 3, &removed).await;
    }
}

/// A place is the one its connection took: a member removed during its handshakes keeps them open,
/// and from then on takes the shared places; taken as a member again, it has its own at once, also
/// while the shared ones are full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_that_changes_during_its_handshakes_keeps_their_places() {
    let c = voter_solo(NEVER).await;
    let mut as_member = silent(&c, 2, 4).await;
    for former in [2, 3] {
        c.change(former, |m| m.removed = true);
    }
    let mut as_former = silent(&c, 2, 2).await;
    as_former.extend(silent(&c, 3, 2).await);
    assert!(shed(&c, 2).await, "the shared places are taken");
    for s in as_member.iter_mut().chain(&mut as_former) {
        assert!(!closed(s, Duration::from_millis(50)).await, "cut");
    }
    drop(as_member);
    c.change(2, |m| m.removed = false);
    gets_through(&c, 2).await;
    drop(as_former);
}

/// Two members at one address share its places: before TLS only the address is known.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_members_at_one_address_share_its_places() {
    let c = solo(NEVER).await;
    c.change(3, |m| m.address.set_ip(c.ip(2)));
    let _held = silent(&c, 2, 4).await;
    assert!(shed(&c, 2).await);
}

/// As whose an address is taken: a current member's, also when a former member had it and in its
/// IPv6-mapped form; a former member's alone; no one's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_is_a_current_members_before_a_former_ones() {
    let mut c = voter_solo(Limits::DEFAULT).await;
    c.change(2, |m| m.removed = true);
    let store = c.store(1).clone();
    let gate = c.authority(&store).with_formers();
    assert_eq!(gate.source(c.ip(3)), Some(Source::Member));
    assert_eq!(gate.source(c.ip(2)), Some(Source::Other));
    assert_eq!(gate.source(c.ip(9)), None);
    c.change(3, |m| m.address.set_ip(c.ip(2)));
    assert_eq!(gate.source(c.ip(2)), Some(Source::Member));
    let IpAddr::V4(two) = c.ip(2) else {
        unreachable!("an IPv4 address")
    };
    let mapped = IpAddr::V6(two.to_ipv6_mapped());
    assert_eq!(gate.source(mapped), Some(Source::Member));
}
