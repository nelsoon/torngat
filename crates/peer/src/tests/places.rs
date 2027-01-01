//! Who holds a place on the peer listener, and for how long (#205 items 3 and 8a): the listener's
//! check of established connections, the dialer's replacement of an old connection, the
//! listener's maximum age, and the handshakes of one address.

use std::time::Instant;

use time::OffsetDateTime;
use tonic::{Code, Request};

use super::sockets::{
    authorized, closed, connect_from, dial, get, peer_config, refused_with, snapshots, solo,
    transfer, until,
};
use super::*;
use crate::auth::{Call, Keeps, Refusal};
use crate::*;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A read index of member 2 to member 1 on `ch`.
async fn ask(c: &Cluster, ch: Channel) -> Result<ReadIndexReply, tonic::Status> {
    ask_read_index(ch, envelope(&c.uid, 2, 1)).await
}

/// Full and resumed handshakes of member `id`'s listener.
fn handshakes(c: &Cluster, id: NodeId) -> u64 {
    get(&c.stats(id).full_handshakes) + get(&c.stats(id).resumed_handshakes)
}

/// [`solo`] on a voter's listener (`Wired::controller_listener`'s authority): it also takes the
/// address of a removed record (Q10-2 a′).
pub(super) async fn voter_solo(limits: Limits) -> Cluster {
    let mut c = Cluster::new();
    c.limits = limits;
    c.formers = true;
    for id in 1..=3 {
        c.add(id, Kind::Controller).await;
    }
    c.start(1, None).await;
    init_voters(c.store(1), &[1, 2]).await;
    c
}

/// #205 item 3 (a): on a voter's listener, which takes a removed member's address again (it hears
/// its refusal on a new connection), a removed member's idle connections (no call, pings answered)
/// are closed within the listener's check, and their places are given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_loses_its_places_within_the_check() {
    let c = voter_solo(Limits {
        connection_check: ms(200),
        connections: 2,
        ..Limits::DEFAULT
    })
    .await;
    let stats = c.stats(1);
    let (a, b) = (
        dial(&c, &peer_config(&c, 2, 1), 1, 2),
        dial(&c, &peer_config(&c, 2, 1), 1, 2),
    );
    authorized(ask(&c, a.clone()).await);
    authorized(ask(&c, b.clone()).await);
    // Both places taken: member 3's connection is closed after TLS.
    let as_m3 = || dial(&c, &peer_config(&c, 3, 1), 1, 3);
    assert!(
        ask_read_index(as_m3(), envelope(&c.uid, 3, 1))
            .await
            .is_err()
    );
    until("no place for member 3", || {
        get(&stats.refused_connections) == 1
    })
    .await;
    tokio::time::sleep(ms(500)).await;
    assert_eq!(get(&stats.closed_connections), 0, "a member's places stay");
    c.change(2, |m| m.removed = true);
    until("both of the removed member's connections closed", || {
        get(&stats.closed_connections) == 2
    })
    .await;
    // Its places are given back: member 3's call reaches the gate.
    refused_with(
        ask_read_index(as_m3(), envelope(&c.uid, 3, 1)).await,
        Refusal::NotInMembership,
    );
    drop((a, b));
}

/// #205 item 3 (a), Q461 c: on a listener that takes no former address (a plain listener; a
/// voter's while a recovery waits for an old voter), a removed member could not connect again
/// (closed before TLS as no member's address), so the check does not close its open connection
/// before a call on it is refused as removed (its leave guard's evidence), nor before
/// `removed_grace` (here the default, 60 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_keeps_its_connection_where_its_address_is_not_taken_again() {
    let c = solo(Limits {
        connection_check: ms(100),
        ..Limits::DEFAULT
    })
    .await;
    let stats = c.stats(1);
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    authorized(ask(&c, ch.clone()).await);
    let made = handshakes(&c, 1);
    c.change(2, |m| m.removed = true);
    // Several checks pass.
    tokio::time::sleep(ms(600)).await;
    assert_eq!(get(&stats.closed_connections), 0, "its connection closed");
    refused_with(ask(&c, ch.clone()).await, Refusal::Removed);
    assert_eq!(handshakes(&c, 1), made, "heard on another connection");
    // Its address is not taken again: a new connection never reaches the gate.
    assert!(
        ask(&c, dial(&c, &peer_config(&c, 2, 1), 1, 2))
            .await
            .is_err()
    );
    until("closed before TLS", || get(&stats.refused_source) == 1).await;
    drop(ch);
}

/// #205 item 3 (a), Q461 c: on a listener that takes no former address, a removed member's call
/// on its kept connection is answered "removed", and that connection is then closed within the
/// next checks (at least one check after the refusal, at most two): the refusal reached the client
/// before the close, and the connection's next call fails without an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_hears_its_refusal_then_loses_its_connection() {
    let every = ms(100);
    let c = solo(Limits {
        connection_check: every,
        ..Limits::DEFAULT
    })
    .await;
    let stats = c.stats(1);
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    authorized(ask(&c, ch.clone()).await);
    let made = handshakes(&c, 1);
    c.change(2, |m| m.removed = true);
    tokio::time::sleep(every * 4).await;
    assert_eq!(
        get(&stats.closed_connections),
        0,
        "closed before its refusal"
    );
    refused_with(ask(&c, ch.clone()).await, Refusal::Removed);
    let heard = Instant::now();
    assert_eq!(handshakes(&c, 1), made, "heard on another connection");
    until("closed after its refusal", || {
        get(&stats.closed_connections) == 1
    })
    .await;
    assert!(
        heard.elapsed() < every * 2 + ms(400),
        "closed {:?} after its refusal",
        heard.elapsed()
    );
    let after = ask(&c, ch.clone()).await;
    assert!(
        after
            .as_ref()
            .err()
            .is_some_and(|s| s.message() != Refusal::Removed.to_string()),
        "answered on a closed connection: {after:?}"
    );
    drop(ch);
}

/// #205 item 3 (a), Q461 c: on a listener that takes no former address, a removed member that makes
/// no call on its kept connection loses it at `removed_grace` (here 600 ms) after the check first
/// judged it removed, not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_that_makes_no_call_loses_its_connection_at_the_grace() {
    let (every, grace) = (ms(100), ms(600));
    let c = solo(Limits {
        connection_check: every,
        removed_grace: grace,
        ..Limits::DEFAULT
    })
    .await;
    let stats = c.stats(1);
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    authorized(ask(&c, ch.clone()).await);
    let removed = Instant::now();
    c.change(2, |m| m.removed = true);
    tokio::time::sleep(grace / 2).await;
    assert_eq!(get(&stats.closed_connections), 0, "closed before the grace");
    until("closed at the grace", || {
        get(&stats.closed_connections) == 1
    })
    .await;
    let after = removed.elapsed();
    assert!(after >= grace, "closed {after:?} after its removal");
    assert!(
        after < grace + every * 2 + ms(400),
        "closed {after:?} after its removal"
    );
    drop(ch);
}

/// #205 item 3, Q461 c (security review): a snapshot transfer begun before its sender was removed
/// is refused as removed before it is installed (its connection is kept on this listener, which
/// takes no former address, and the stream was admitted at its first message). The refusal counts
/// as heard: the connection is closed at the next checks, not at the grace (60 s here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_begun_before_its_senders_removal_is_not_installed() {
    let c = solo(Limits {
        connection_check: ms(100),
        ..Limits::DEFAULT
    })
    .await;
    let stats = c.stats(1);
    let mut client = snapshots(&c);
    let stream = transfer(&c.uid, &[1; 8], ms(100));
    let (sent, ()) = tokio::join!(client.install_snapshot(Request::new(stream)), async {
        // Admitted by the gate before the removal: not a refusal of the call's start.
        until("the transfer took the slot", || {
            get(&stats.snapshots_started) == 1
        })
        .await;
        c.change(2, |m| m.removed = true);
    });
    let s = sent.unwrap_err();
    let want = Refusal::Removed.status();
    assert_eq!(
        (s.code(), s.message()),
        (want.code(), want.message()),
        "{s:?}"
    );
    let heard = Instant::now();
    until("closed after its refusal", || {
        get(&stats.closed_connections) == 1
    })
    .await;
    assert!(
        heard.elapsed() < ms(100) * 2 + ms(400),
        "closed {:?} after its refusal",
        heard.elapsed()
    );
}

/// #205 item 3 (a): an idle connection is closed at the first check after its certificate's end
/// on this replica's clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_whose_certificate_expired_is_closed() {
    let c = solo(Limits {
        connection_check: ms(200),
        ..Limits::DEFAULT
    })
    .await;
    let stats = c.stats(1);
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    authorized(ask(&c, ch.clone()).await);
    tokio::time::sleep(ms(500)).await;
    assert_eq!(get(&stats.closed_connections), 0);
    c.skew
        .set(torngat_pki::MEMBER_LIFETIME + time::Duration::hours(1));
    until("the expired connection closed", || {
        get(&stats.closed_connections) == 1
    })
    .await;
    drop(ch);
}

/// #205 F2: a dialer replaces its connection once it is older than its age, and the new one
/// presents the certificate held then. Member 2's certificate ends in a day; it is renewed; the
/// listener's clock passes the first certificate's end: the open connection is refused as
/// expired, and after the age the dialer's calls are taken on a new connection. Before, the
/// connection was kept as long as the record did not change, refused at every call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dialer_replaces_a_connection_before_its_certificate_ends() {
    let c = solo(Limits::DEFAULT).await;
    let now = OffsetDateTime::now_utc();
    let old = Cred::new(&c.ca, "m2", now - time::Duration::days(29));
    c.change(2, |m| m.spki_sha256 = old.spki());
    let cert = old.cert(&c.ca);
    let d = Dialer::new(2, c.uid, c.ca.cert_der(), cert.clone(), c.roster.clone())
        .with_connection_age(ms(300));
    authorized(ask(&c, d.channel(1).unwrap()).await);
    let before = handshakes(&c, 1);
    let renewed =
        c.ca.sign_peer(&old.node, &old.key.subject_public_key_info(), now)
            .unwrap();
    cert.replace(chain(&c.ca, &renewed)).unwrap();
    c.skew.set(time::Duration::days(2));
    refused_with(ask(&c, d.channel(1).unwrap()).await, Refusal::Expired);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match ask(&c, d.channel(1).unwrap()).await {
            Err(s) if s.message() == "not the leader" => break,
            r => assert!(
                tokio::time::Instant::now() < deadline,
                "the connection was not replaced: {r:?}"
            ),
        }
        tokio::time::sleep(ms(50)).await;
    }
    assert!(handshakes(&c, 1) > before, "a new handshake");
}

/// The replacement is made before it is used: while it is being made (held 500 ms), calls go on
/// the old connection within their usual time; then the new one is in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_call_waits_for_a_replaced_connection() {
    let mut c = solo(Limits::DEFAULT).await;
    let d = c
        .dialer(2)
        .with_connection_age(ms(200))
        .with_renew_delay(ms(500));
    authorized(ask(&c, d.channel(1).unwrap()).await);
    assert_eq!(handshakes(&c, 1), 1);
    tokio::time::sleep(ms(250)).await;
    // This call starts the replacement, and goes on the old connection.
    authorized(ask(&c, d.channel(1).unwrap()).await);
    assert!(d.renewing(1));
    let mut calls = 0;
    while d.renewing(1) {
        let t = Instant::now();
        authorized(ask(&c, d.channel(1).unwrap()).await);
        assert!(t.elapsed() < ms(250), "a call waited: {:?}", t.elapsed());
        calls += 1;
        tokio::time::sleep(ms(50)).await;
    }
    assert!(calls >= 3, "{calls}");
    authorized(ask(&c, d.channel(1).unwrap()).await);
    assert_eq!(handshakes(&c, 1), 2, "the replacement's handshake");
}

/// A replacement that fails (every handshake place of the dialer's address held, so the listener
/// closes it before TLS) keeps the old connection, which serves, and is tried again at a later
/// call (here 50 ms after the failure); once the places are free, it is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_that_fails_keeps_the_connection_and_is_tried_again() {
    let mut c = solo(Limits::DEFAULT).await;
    let stats = c.nodes[&1].stats.clone();
    let to = c.record(1).address;
    let d = c
        .dialer(2)
        .with_connection_age(ms(200))
        .with_renew_retry(ms(50));
    authorized(ask(&c, d.channel(1).unwrap()).await);
    let mut held = Vec::new();
    for _ in 0..MAX_HANDSHAKES_PER_ADDRESS {
        held.push(connect_from(2, to).await);
    }
    tokio::time::sleep(ms(250)).await;
    for _ in 0..5 {
        authorized(ask(&c, d.channel(1).unwrap()).await);
        tokio::time::sleep(ms(100)).await;
    }
    assert!(get(&stats.shed) >= 2, "tried again: {}", get(&stats.shed));
    assert_eq!(handshakes(&c, 1), 1);
    drop(held);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while handshakes(&c, 1) < 2 {
        assert!(tokio::time::Instant::now() < deadline, "never replaced");
        authorized(ask(&c, d.channel(1).unwrap()).await);
        tokio::time::sleep(ms(50)).await;
    }
}

/// A failed replacement is not tried again at once: calls every 50 ms after it (a heartbeat's
/// pace) start no handshake until [`crate::RENEW_RETRY`] has passed, and go on the old connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_replacement_is_not_tried_again_at_once() {
    let mut c = solo(Limits::DEFAULT).await;
    let stats = c.nodes[&1].stats.clone();
    let to = c.record(1).address;
    let d = c.dialer(2).with_connection_age(ms(200));
    authorized(ask(&c, d.channel(1).unwrap()).await);
    let mut held = Vec::new();
    for _ in 0..MAX_HANDSHAKES_PER_ADDRESS {
        held.push(connect_from(2, to).await);
    }
    tokio::time::sleep(ms(250)).await;
    authorized(ask(&c, d.channel(1).unwrap()).await);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while d.renewing(1) || get(&stats.shed) == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the replacement never failed"
        );
        tokio::time::sleep(ms(10)).await;
    }
    for _ in 0..20 {
        authorized(ask(&c, d.channel(1).unwrap()).await);
        assert!(!d.renewing(1), "tried again at once");
        tokio::time::sleep(ms(50)).await;
    }
    assert_eq!(get(&stats.shed), 1, "one handshake shed, not one per call");
    assert_eq!(handshakes(&c, 1), 1);
    drop(held);
}

/// #205 item 3 (c): the listener closes a connection at its age (±10%): an idle one is gone (the
/// channel's next call needs a new handshake); a call in progress at the age ends normally
/// within the grace; one still in progress at the age and the grace is cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_listener_closes_a_connection_at_its_age() {
    let c = solo(Limits {
        connection_age: ms(500),
        connection_age_grace: ms(1000),
        connection_check: ms(100),
        ..Limits::DEFAULT
    })
    .await;
    let ch = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    authorized(ask(&c, ch.clone()).await);
    assert_eq!(handshakes(&c, 1), 1);
    tokio::time::sleep(ms(1000)).await;
    authorized(ask(&c, ch.clone()).await);
    assert_eq!(handshakes(&c, 1), 2, "closed at its age");
    // A transfer of 800 ms on a new connection: past the age (at most 550 ms), within the age and
    // the grace (at least 1450 ms).
    let s = snapshots(&c)
        .install_snapshot(Request::new(transfer(&c.uid, &[1; 8], ms(100))))
        .await
        .unwrap_err();
    assert_eq!(s.code(), Code::InvalidArgument, "{s:?}");
    assert!(s.message().contains("snapshot"), "{s:?}");
    // A transfer of 3 s: past the age and the grace (at most 1550 ms), cut.
    let closed_before = get(&c.stats(1).closed_connections);
    let s = snapshots(&c)
        .install_snapshot(Request::new(transfer(&c.uid, &[1; 20], ms(150))))
        .await
        .unwrap_err();
    assert_ne!(s.code(), Code::InvalidArgument, "not cut: {s:?}");
    assert_eq!(get(&c.stats(1).closed_connections), closed_before + 1);
}

/// A connection of which some call would be taken keeps its place over ten checks: a voter's,
/// and the bootstrap leader's on a joining replica. (A standby's, whose read index alone is
/// taken, needs a leader to add it as a learner, which this cluster has not: not covered here.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_whose_calls_would_be_taken_keeps_its_place() {
    let mut c = solo(Limits {
        connection_check: ms(100),
        ..Limits::DEFAULT
    })
    .await;
    c.add(4, Kind::Controller).await;
    let leader = c.record(2);
    c.start(4, Some(Bootstrap { leader })).await;
    let voter = dial(&c, &peer_config(&c, 2, 1), 1, 2);
    authorized(ask(&c, voter.clone()).await);
    // The bootstrap leader may only append and send a snapshot there: its read index is refused,
    // on a connection that stays.
    let named = dial(&c, &peer_config(&c, 2, 4), 4, 2);
    refused_with(
        ask_read_index(named.clone(), envelope(&c.uid, 2, 4)).await,
        Refusal::NotAllowed,
    );
    tokio::time::sleep(ms(1100)).await;
    assert_eq!(get(&c.stats(1).closed_connections), 0);
    assert_eq!(get(&c.stats(4).closed_connections), 0);
    authorized(ask(&c, voter).await);
    assert_eq!(handshakes(&c, 1), 1, "the same connection");
    assert_eq!(handshakes(&c, 4), 1, "the same connection");
    c.stop_all().await;
}

/// Records that cannot be read.
#[derive(Debug)]
struct Unreadable;

impl Roster for Unreadable {
    fn members(&self) -> Option<Arc<Vec<Member>>> {
        None
    }
}

/// While the records cannot be read, no connection is judged: nothing is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_closed_while_the_records_cannot_be_read() {
    let ca = Ca::generate().unwrap();
    let cred = Cred::new(&ca, "m2", OffsetDateTime::now_utc());
    let dir = TempDir::new().unwrap();
    let store = Store::open(
        dir.path(),
        1,
        torngat_store::default_config(),
        torngat_store::nonet::NoNetwork,
    )
    .await
    .unwrap();
    lead_alone(&store).await;
    let authority = Authority::new(
        store.clone(),
        ClusterUid::from_bytes([1; 16]),
        Arc::new(Unreadable),
    );
    assert_eq!(
        authority.keeps(&[&chain(&ca, &cred.issued)]).await,
        [Keeps::Unknown]
    );
    store.shutdown().await.unwrap();
}

/// While Raft cannot be read (it has stopped here), no connection is judged but by its certificate
/// alone: a member's, a removed member's and one that no record names keep their places, an
/// expired one is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_expired_certificate_is_closed_while_raft_cannot_be_read() {
    let mut c = solo(Limits::DEFAULT).await;
    c.change(3, |m| m.removed = true);
    let store = c.store(1).clone();
    let authority = c.authority(&store);
    let now = OffsetDateTime::now_utc();
    let stranger = Cred::new(&c.ca, "m9", now);
    let expired = Cred::new(&c.ca, "m2", now - time::Duration::days(400));
    let certs = [&c.creds[&2], &c.creds[&3], &stranger, &expired].map(|k| chain(&c.ca, &k.issued));
    let certs: Vec<&[_]> = certs.iter().map(Vec::as_slice).collect();
    let before = authority.keeps(&certs).await;
    assert_eq!(before[0], Keeps::Yes);
    assert!(matches!(before[1], Keeps::ToHearRemoval(_)), "{before:?}");
    assert!(
        matches!(before[2], Keeps::No(Refusal::NotMember, _)),
        "{before:?}"
    );
    store.shutdown().await.unwrap();
    let judged = authority.keeps(&certs).await;
    assert_eq!(
        judged[..3],
        [Keeps::Unknown, Keeps::Unknown, Keeps::Unknown]
    );
    assert!(
        matches!(judged[3], Keeps::No(Refusal::Expired, _)),
        "{judged:?}"
    );
}

/// Records of which one could not be read (`LeftOut::unreadable`): none is held.
#[derive(Debug)]
struct PartlyUnreadable;

impl Roster for PartlyUnreadable {
    fn members(&self) -> Option<Arc<Vec<Member>>> {
        Some(Arc::default())
    }

    fn members_with_left_out(&self) -> Option<(Arc<Vec<Member>>, Arc<LeftOut>)> {
        Some((Arc::default(), Arc::new(LeftOut { unreadable: true })))
    }
}

/// While a member record cannot be read, a connection that no record names keeps its place (its
/// record may be the one left out: a named or introduced leader, a member), and only its
/// certificate is judged: an expired one is still closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_cannot_be_read_closes_only_what_the_certificate_refuses() {
    let ca = Ca::generate().unwrap();
    let now = OffsetDateTime::now_utc();
    let current = Cred::new(&ca, "m2", now);
    let expired = Cred::new(&ca, "m3", now - time::Duration::days(400));
    let dir = TempDir::new().unwrap();
    let store = Store::open(
        dir.path(),
        1,
        torngat_store::default_config(),
        torngat_store::nonet::NoNetwork,
    )
    .await
    .unwrap();
    lead_alone(&store).await;
    let authority = Authority::new(
        store.clone(),
        ClusterUid::from_bytes([1; 16]),
        Arc::new(PartlyUnreadable),
    );
    let judged = authority
        .keeps(&[&chain(&ca, &current.issued), &chain(&ca, &expired.issued)])
        .await;
    assert_eq!(judged[0], Keeps::Unknown);
    assert!(
        matches!(judged[1], Keeps::No(Refusal::Expired, _)),
        "{:?}",
        judged[1]
    );
    store.shutdown().await.unwrap();
}

/// Records of which one could not be read, and a removed record (#205 item 3, pre-PR review).
#[derive(Debug)]
struct PartlyUnreadableWith(Arc<Vec<Member>>);

impl Roster for PartlyUnreadableWith {
    fn members(&self) -> Option<Arc<Vec<Member>>> {
        Some(self.0.clone())
    }

    fn members_with_left_out(&self) -> Option<(Arc<Vec<Member>>, Arc<LeftOut>)> {
        Some((self.0.clone(), Arc::new(LeftOut { unreadable: true })))
    }
}

/// While a member record cannot be read, a connection whose key a removed record pins is still
/// judged removed (a removal of its own key is final): on a listener that takes no former address
/// it waits to hear its refusal, and is not kept for as long as a record cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_is_judged_while_a_record_cannot_be_read() {
    let ca = Ca::generate().unwrap();
    let cred = Cred::new(&ca, "m2", OffsetDateTime::now_utc());
    let dir = TempDir::new().unwrap();
    let store = Store::open(
        dir.path(),
        1,
        torngat_store::default_config(),
        torngat_store::nonet::NoNetwork,
    )
    .await
    .unwrap();
    lead_alone(&store).await;
    let removed = Member {
        id: 2,
        node: name("m2"),
        address: "192.0.2.2:7445".parse().unwrap(),
        spki_sha256: cred.spki(),
        kind: Kind::Controller,
        removed: true,
        learns: false,
        removing: false,
    };
    let authority = Authority::new(
        store.clone(),
        ClusterUid::from_bytes([1; 16]),
        Arc::new(PartlyUnreadableWith(Arc::new(vec![removed]))),
    );
    let judged = authority.keeps(&[&chain(&ca, &cred.issued)]).await;
    assert!(
        matches!(judged[0], Keeps::ToHearRemoval(_)),
        "{:?}",
        judged[0]
    );
    store.shutdown().await.unwrap();
}

/// `Call::ALL` holds each call once (the match fails to build when a call is added).
#[test]
fn every_call_is_in_all() {
    fn index(c: Call) -> usize {
        match c {
            Call::Append => 0,
            Call::Vote => 1,
            Call::PreVote => 2,
            Call::TransferLeader => 3,
            Call::Snapshot => 4,
            Call::ReadIndex => 5,
            Call::Recovered => 6,
            Call::RenewPeer => 7,
            Call::ControllerKeys => 8,
            Call::ApiCertificate => 9,
            Call::Leader => 10,
            Call::Customers => 11,
        }
    }
    let mut seen = [false; Call::ALL.len()];
    for c in Call::ALL {
        assert!(!seen[index(c)], "{c:?} twice");
        seen[index(c)] = true;
    }
    assert!(seen.iter().all(|s| *s));
}

/// #205 item 8a: with [`MAX_HANDSHAKES_PER_ADDRESS`] silent connections from one member's address
/// held, one more from it is closed at once, and one from another member's address reaches the
/// handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_address_holds_at_most_n_handshakes() {
    let c = solo(Limits::DEFAULT).await;
    let stats = c.stats(1);
    let to = c.record(1).address;
    let mut held = Vec::new();
    for _ in 0..MAX_HANDSHAKES_PER_ADDRESS {
        held.push(connect_from(2, to).await);
    }
    tokio::time::sleep(ms(200)).await;
    assert_eq!(get(&stats.shed), 0);
    let mut one_more = connect_from(2, to).await;
    assert!(
        closed(&mut one_more, Duration::from_secs(2)).await,
        "n + 1 from one address closed"
    );
    assert_eq!(get(&stats.shed), 1);
    let mut other = connect_from(3, to).await;
    assert!(
        !closed(&mut other, ms(300)).await,
        "another address reaches the handshake"
    );
    for s in &mut held {
        assert!(!closed(s, ms(50)).await, "n held");
    }
}

/// gRFC A9's jitter: a connection's age is its base ±10%, drawn from the dialer's source of
/// samples (injected here), and the system's draws differ.
#[test]
fn a_connection_age_is_jittered_by_at_most_ten_percent() {
    let h = Duration::from_secs(3600);
    let within = |a: Duration| a >= h.mul_f64(0.9) - ms(1) && a <= h.mul_f64(1.1) + ms(1);
    for s in [0, 1, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
        assert!(within(jittered(h, s)), "{s}");
    }
    assert!(jittered(h, 0) < h.mul_f64(0.91));
    assert!(jittered(h, u64::MAX) > h.mul_f64(1.09));
    let ca = Ca::generate().unwrap();
    let cred = Cred::new(&ca, "m2", OffsetDateTime::now_utc());
    let dialer = |jitter: crate::dial::Jitter| {
        Dialer::new(
            2,
            ClusterUid::from_bytes([1; 16]),
            ca.cert_der(),
            cred.cert(&ca),
            StaticRoster::new(vec![]),
        )
        .with_jitter(jitter)
    };
    assert_eq!(
        dialer(Arc::new(|| 0)).age(),
        jittered(DIAL_CONNECTION_AGE, 0)
    );
    assert_eq!(
        dialer(Arc::new(|| u64::MAX)).age(),
        jittered(DIAL_CONNECTION_AGE, u64::MAX)
    );
    let system: Vec<Duration> = (0..16).map(|_| jittered(h, jitter_sample())).collect();
    assert!(system.iter().all(|a| within(*a)));
    assert!(system.iter().any(|a| *a != system[0]), "the draws differ");
}
