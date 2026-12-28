//! No test here depends on how fast the machine is: requests are held by a hook of the store or by
//! places the test took, and what must come is waited for with a long deadline.

#![allow(clippy::unwrap_used, clippy::panic)]

use torngat_api::Name;

use super::*;

/// Four shared places, and one in each reserve.
const SMALL: Bounds = Bounds {
    side: "customers",
    total: 6,
    loopback_reserve: 1,
    platform_reserve: 1,
    key_reserve: 0,
    per_principal: 2,
};
/// [`free`] of [`SMALL`] with nothing taken.
const ALL_FREE: (u32, u32, u32, usize) = (1, 4, 1, 0);

/// The holder of the administrator key number `i`.
fn key(i: u8) -> Principal {
    Principal::AdminKey {
        name: Name::new(format!("k{i}")).unwrap(),
        fingerprint: AdminFingerprint([i; 32]),
    }
}

/// Free places of each part (loopback, shared, platform), and how many principals have a count.
fn free(p: &Places) -> (u32, u32, u32, usize) {
    let st = p.lock();
    (st.loopback, st.shared, st.platform, st.by_key.len())
}

/// What this minute's counts say: the peak, and the refusals by reason.
fn minute(p: &Places) -> (u32, u64, u64) {
    let m = &p.lock().minute;
    (m.peak, m.busy, m.over_own)
}

/// The bounds; and the API's requests alone, which make their calls one after another, cannot fill
/// the calls in flight of the handle on the store.
#[test]
fn the_bounds_are_pinned() {
    assert_eq!(
        Bounds::default(),
        Bounds {
            side: "customers",
            total: 320,
            loopback_reserve: 32,
            platform_reserve: 32,
            key_reserve: 16,
            per_principal: 128,
        }
    );
    assert_eq!(
        Bounds::operators(),
        Bounds {
            side: "operators",
            total: 128,
            loopback_reserve: 32,
            platform_reserve: 16,
            key_reserve: 16,
            per_principal: 64,
        }
    );
    let both = MAX_REQUESTS + OPERATORS_MAX_REQUESTS;
    assert!((both as usize) < torngat_seam::bounds::CALLS_IN_FLIGHT);
    assert_eq!(LOG_EVERY, Duration::from_secs(60));
    assert_eq!(free(&Places::default()), (32, 256, 32, 0));
    assert_eq!(free(&Places::operators()), (32, 80, 16, 0));
}

/// A request refused, by either bound, takes nothing: no place, no count.
#[test]
fn a_place_is_taken_all_or_nothing() {
    let p = Places::with(SMALL);
    let mut held = vec![
        p.take(Listener::Network, &key(1)).unwrap(),
        p.take(Listener::Network, &key(1)).unwrap(),
    ];
    let before = free(&p);
    let r = p.take(Listener::Network, &key(1));
    assert!(matches!(r, Err(ApiError::PrincipalInFlight)), "{r:?}");
    assert_eq!(free(&p), before);
    // Another key is served, up to the total.
    for i in [2, 2, 3] {
        held.push(p.take(Listener::Network, &key(i)).unwrap());
    }
    let before = free(&p);
    assert_eq!(before, (1, 0, 0, 3));
    for i in [3, 4] {
        let r = p.take(Listener::Network, &key(i));
        assert!(matches!(r, Err(ApiError::ApiBusy)), "{r:?}");
        assert_eq!(free(&p), before);
    }
    // One at its own bound hears of that, not of the controller's load.
    let r = p.take(Listener::Network, &key(1));
    assert!(matches!(r, Err(ApiError::PrincipalInFlight)), "{r:?}");
}

/// Whatever the network takes, the places kept for the loopback listener are there; that listener
/// takes them first and has no bound per key.
#[test]
fn the_loopback_reserve_is_not_taken_from_the_network() {
    let p = Places::default();
    let mut network = Vec::new();
    for i in 1..=u8::MAX {
        while let Ok(h) = p.take(Listener::Network, &key(i)) {
            network.push(h);
        }
    }
    assert_eq!(network.len(), 288);
    assert_eq!(free(&p).0, LOOPBACK_RESERVE);
    let own: Vec<_> = (0..LOOPBACK_RESERVE)
        .map(|_| p.take(Listener::Loopback, &key(1)).unwrap())
        .collect();
    let r = p.take(Listener::Loopback, &key(1));
    assert!(matches!(r, Err(ApiError::ApiBusy)), "{r:?}");
    // Given back to the part they came from: the network gains none of them.
    drop(own);
    assert_eq!(free(&p).0, LOOPBACK_RESERVE);
    let r = p.take(Listener::Network, &key(200));
    assert!(matches!(r, Err(ApiError::ApiBusy)), "{r:?}");
    drop(network);
    let all: Vec<_> = (0..MAX_REQUESTS)
        .map(|_| p.take(Listener::Loopback, &key(1)).unwrap())
        .collect();
    assert_eq!(p.in_flight(), MAX_REQUESTS);
    drop(all);
    assert_eq!(free(&p), (32, 256, 32, 0));
}

/// A caller that runs the platform leaves its reserve for last; any other caller never takes from
/// it, nor, from the network, from the loopback listener's.
#[test]
fn a_platform_caller_takes_the_shared_part_first() {
    let p = Places::with(Bounds {
        per_principal: 6,
        ..SMALL
    });
    let first = p.take(Listener::Network, &key(1)).unwrap();
    assert_eq!(first.part, Part::Shared);
    let others: Vec<_> =
        std::iter::from_fn(|| p.take_as(Listener::Network, &key(2), false).ok()).collect();
    assert_eq!(others.len(), 3);
    assert!(others.iter().all(|h| h.part == Part::Shared));
    assert_eq!(free(&p), (1, 0, 1, 2));
    let last = p.take(Listener::Network, &key(1)).unwrap();
    assert_eq!(last.part, Part::Platform);
    let own = p.take_as(Listener::Loopback, &key(2), false).unwrap();
    assert_eq!(own.part, Part::Loopback);
    assert_eq!(free(&p), (0, 0, 0, 2));
}

/// Every administrator key runs the platform.
#[test]
fn an_administrator_key_runs_the_platform() {
    assert!(runs_the_platform(&key(1)));
}

/// A principal's count goes with its last request: the counts hold no one who holds no place.
#[test]
fn a_count_at_zero_is_dropped() {
    let p = Places::with(SMALL);
    let (a, b) = (
        p.take(Listener::Network, &key(1)).unwrap(),
        p.take(Listener::Network, &key(1)).unwrap(),
    );
    assert_eq!(free(&p).3, 1);
    drop(a);
    assert_eq!(free(&p).3, 1);
    drop(b);
    assert_eq!(free(&p), ALL_FREE);
    // A request on the loopback listener is in no count of its key.
    let _held = p.take(Listener::Loopback, &key(1)).unwrap();
    assert_eq!(free(&p).3, 0);
}

/// A seeded walk of 20,000 steps: at each, what is taken is what the walk holds, no bound is
/// passed, and a request is refused only when its bound is reached; given back in any order, all
/// is free again.
#[test]
fn every_order_of_take_and_give_back_ends_at_zero() {
    let p = Places::with(SMALL);
    let mut held: Vec<Held> = Vec::new();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut random = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        usize::try_from(x % n as u64).unwrap()
    };
    let (mut taken, mut refused) = (0, 0);
    for step in 0..20_000 {
        if random(5) < 2 && !held.is_empty() {
            drop(held.swap_remove(random(held.len())));
        } else {
            let who = key(u8::try_from(random(4)).unwrap());
            let platform = random(2) == 0;
            let from = [Listener::Network, Listener::Loopback][random(2)];
            let mine = |h: &&Held| h.counted == Some(Caller::from(&who));
            let own = held.iter().filter(mine).count();
            let of = |part| held.iter().filter(|h| h.part == part).count();
            let room = of(Part::Shared) < 4
                || (platform && of(Part::Platform) < 1)
                || (from == Listener::Loopback && of(Part::Loopback) < 1);
            match p.take_as(from, &who, platform) {
                Ok(h) => {
                    assert!(room, "step {step}");
                    assert!(from == Listener::Loopback || own < 2, "step {step}");
                    held.push(h);
                    taken += 1;
                }
                Err(ApiError::PrincipalInFlight) => {
                    assert!(from == Listener::Network && own == 2, "step {step}");
                    refused += 1;
                }
                Err(ApiError::ApiBusy) => {
                    assert!(!room, "step {step}");
                    refused += 1;
                }
                Err(e) => panic!("step {step}: {e:?}"),
            }
        }
        assert_eq!(p.in_flight() as usize, held.len(), "step {step}");
    }
    assert!(taken > 1000 && refused > 1000, "{taken} {refused}");
    held.clear();
    assert_eq!(free(&p), ALL_FREE);
}

/// The minute's line: none while nothing was refused and no peak passed half its bound; else the
/// peaks, the refusals by reason and the three keys refused most, once. Peaks start again from
/// what is in flight.
#[test]
fn the_minute_s_summary_says_what_was_held_back_and_only_then() {
    let p = Places::with(SMALL);
    assert_eq!(p.take_summary(), None);
    drop(p.take(Listener::Network, &key(1)).unwrap());
    assert_eq!(p.take_summary(), None, "a peak of 1 of 2, and 1 of 6");
    let held: Vec<_> = [1, 1, 2, 2, 3]
        .into_iter()
        .map(|i| p.take(Listener::Network, &key(i)).unwrap())
        .collect();
    for (i, times) in [(1, 3), (2, 1), (3, 2), (4, 4)] {
        for _ in 0..times {
            assert!(p.take(Listener::Network, &key(i)).is_err());
        }
    }
    let said = |i, n| (key(i).name().to_string(), Caller::from(&key(i)), n);
    assert_eq!(
        p.take_summary().unwrap(),
        Summary {
            peak: 5,
            peak_of_one: 2,
            busy: 6,
            over_own: 4,
            no_uid: 0,
            most_refused: vec![said(4, 4), said(1, 3), said(3, 2)],
        }
    );
    // Still in flight: still past half.
    let s = p.take_summary().unwrap();
    assert_eq!((s.peak, s.busy, s.over_own), (5, 0, 0));
    assert_eq!(s.most_refused, []);
    drop(held);
    assert!(p.take_summary().is_some(), "in flight within this one");
    assert_eq!(p.take_summary(), None);
}

/// A service account is counted by its uid, apart from another of its name and from the
/// administrator key named as it is, and takes no place kept for who runs the platform.
#[test]
fn a_service_account_has_its_own_count_and_no_reserve() {
    let p = Places::with(SMALL);
    let [app, again] = [1, 2].map(crate::testing::service_account);
    let take = |who: &Principal| p.take(Listener::Network, who);
    let _held = [&app, &app, &again, &again].map(|who| take(who).unwrap());
    assert!(matches!(take(&app), Err(ApiError::PrincipalInFlight)));
    drop(p.take_summary());
    let third = crate::testing::service_account(3);
    assert!(matches!(take(&third), Err(ApiError::ApiBusy)));
    let named = p.take_summary().unwrap().most_refused;
    let uid = Uuid::from_u128(3);
    assert_eq!(named, [(third.name().to_string(), Caller::Account(uid), 1)]);
    assert!(take(&crate::testing::principal()).is_ok(), "the reserve");
}

/// One that acts as accounts of other organizations has one count for all of them and for itself, and
/// takes none of those accounts'.
#[test]
fn a_service_account_is_counted_as_itself_wherever_it_acts() {
    let p = Places::with(SMALL);
    let prog = crate::testing::service_account(1);
    let as_another = |n: u128| {
        let mut there = crate::testing::service_account(n);
        if let Principal::ServiceAccount { account, .. } = &mut there {
            account.acting_for = Some(torngat_iam::ActingFor {
                organization: Name::new("acme").unwrap(),
                organization_uid: Uuid::from_u128(9),
                account: Name::new("prog").unwrap(),
                account_uid: Uuid::from_u128(1),
            });
        }
        there
    };
    let take = |who: &Principal| p.take(Listener::Network, who);
    let _held = [as_another(2), as_another(3)].map(|who| take(&who).unwrap());
    for who in [&prog, &as_another(2), &as_another(4)] {
        assert!(matches!(take(who), Err(ApiError::PrincipalInFlight)));
    }
    assert!(take(&crate::testing::service_account(2)).is_ok());
}

/// A person is counted by their provider and their identifier there, so neither one identifier at
/// two providers nor two people of one share a count; and takes no place kept for who runs the
/// platform. The minute's line has what their provider wrote inside quotes.
#[test]
fn two_people_never_share_a_place_count() {
    let p = Places::with(SMALL);
    let take = |who: &Principal| p.take(Listener::Network, who);
    let [ann, elsewhere, bob] = [(1, "ann"), (2, "ann"), (1, "bob")]
        .map(|(provider, subject)| crate::testing::person(provider, subject));
    let mut held: Vec<_> = [&ann, &ann].map(|who| take(who).unwrap()).into();
    assert!(matches!(take(&ann), Err(ApiError::PrincipalInFlight)));
    held.extend([&elsewhere, &bob].map(|who| take(who).unwrap()));
    assert_eq!(free(&p), (1, 0, 1, 3));
    drop(p.take_summary());
    let forged = crate::testing::person(1, "x\", k1");
    assert!(matches!(take(&forged), Err(ApiError::ApiBusy)));
    let said = in_words(&p.take_summary().unwrap().most_refused);
    let uid = Uuid::from_u128(1);
    assert_eq!(said, format!(r#"user:orgs/acme/idp/"x\", k1" ({uid}): 1"#));
    assert!(take(&crate::testing::principal()).is_ok(), "the reserve");
}

/// A person of the platform runs it: they take a place of its reserve when no other is free, a
/// person of an organization does not.
#[test]
fn a_platform_person_runs_the_platform() {
    let p = Places::with(SMALL);
    let take = |who: &Principal| p.take(Listener::Network, who);
    let customers = (1..).map(|n| crate::testing::person(n, "ann"));
    let held: Vec<_> = customers.map_while(|who| take(&who).ok()).collect();
    assert!(held.iter().all(|h| h.part == Part::Shared));
    let last = take(&crate::testing::operator(1, "ann")).unwrap();
    assert_eq!(last.part, Part::Platform);
}

/// However many people of the platform come, the last 16 of its places stay for administrator keys;
/// a place a person gives back is a person's again.
#[test]
fn people_never_take_the_last_places_of_the_platform() {
    let p = Places::default();
    let take = |who: &Principal| p.take(Listener::Network, who);
    let people = (1..).map(|n| crate::testing::operator(n, "ann"));
    let mut held: Vec<_> = people.map_while(|who| take(&who).ok()).collect();
    assert_eq!(free(&p), (32, 0, 16, 272));
    let bob = crate::testing::operator(1, "bob");
    assert!(matches!(take(&bob), Err(ApiError::ApiBusy)));
    let keys: Vec<_> = (0..16).map(|_| take(&key(1)).unwrap()).collect();
    assert!(keys.iter().all(|h| h.part == Part::Platform));
    assert!(matches!(take(&key(1)), Err(ApiError::ApiBusy)));
    drop(keys);
    assert_eq!(held.pop().unwrap().part, Part::Platform);
    let _bob = take(&bob).unwrap();
    assert!(matches!(take(&bob), Err(ApiError::ApiBusy)));
}

/// The same on the operators' side (#571), where a person takes the shared places alone.
#[test]
fn people_never_take_the_last_places_of_the_operators_side() {
    let p = Places::operators();
    let take = |who: &Principal| p.take(Listener::Network, who);
    let people = (1..).map(|n| crate::testing::operator(n, "ann"));
    let held: Vec<_> = people.map_while(|who| take(&who).ok()).collect();
    assert!(held.iter().all(|h| h.part == Part::Shared));
    assert_eq!(free(&p), (32, 0, 16, 80));
    let keys: Vec<_> = (0..16).map(|_| take(&key(1)).unwrap()).collect();
    assert!(keys.iter().all(|h| h.part == Part::Platform));
    assert!(matches!(take(&key(1)), Err(ApiError::ApiBusy)));
}

/// Nor would a service account of the platform, once there are any (#558): the last places are the
/// administrator keys' alone.
#[test]
fn a_service_account_never_takes_the_last_places_of_the_platform() {
    let p = Places::default();
    let take = |n| p.take_as(Listener::Network, &crate::testing::service_account(n), true);
    let _held: Vec<_> = (1..).map_while(|n| take(n).ok()).collect();
    assert_eq!(free(&p), (32, 0, 16, 272));
    assert_eq!(
        p.take(Listener::Network, &key(1)).unwrap().part,
        Part::Platform
    );
}

/// The refusals kept by name are bounded, whoever is refused; the counts have all.
#[test]
fn the_refusals_named_are_bounded() {
    let p = Places::with(SMALL);
    let _held: Vec<_> = (0..SMALL.total)
        .map(|_| p.take(Listener::Loopback, &key(0)).unwrap())
        .collect();
    for i in 1..=100 {
        assert!(p.take(Listener::Network, &key(i)).is_err());
    }
    assert_eq!(p.lock().minute.refused.of_each.len(), SMALL.total as usize);
    assert_eq!(minute(&p), (SMALL.total, 100, 0));
}

/// What this test's thread logged.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Places {
    /// Requests counted as lacking a permission since the last line about them.
    pub(crate) fn denials(&self) -> u64 {
        self.lock().denied.in_all
    }
}

/// What this thread logs until the guard is dropped: the lines with `text`.
pub(crate) fn logged(text: &'static str) -> (impl Sized, impl Fn() -> Vec<String>) {
    logged_from(tracing::Level::INFO, text)
}

/// The same of what is logged at `level` and above.
pub(crate) fn logged_from(
    level: tracing::Level,
    text: &'static str,
) -> (impl Sized, impl Fn() -> Vec<String>) {
    let logs = Logs::default();
    let writer = logs.clone();
    let all = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_writer(move || writer.clone());
    // With one subscriber in the process, `tracing` asks only the thread that first reaches a log line
    // whether the line is wanted, and keeps the answer for all. With two it asks both (#139).
    let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let set = tracing::subscriber::set_default(all.finish());
    let lines = move || {
        let all = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let of = all.lines().filter(|l| l.contains(text));
        of.map(str::to_owned).collect()
    };
    ((second, set), lines)
}

/// The log has one line at the end of a minute in which something was refused, with the counts and
/// the key's label and fingerprint, and none for a quiet one.
#[tokio::test(start_paused = true)]
async fn a_minute_with_refusals_is_logged_once() {
    let (_set, lines) = logged("API requests at once");
    // Another test's minute with a refusal, on a thread without a subscriber, is logged first.
    let elsewhere = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build();
        runtime.unwrap().block_on(async {
            let p = Places::with(SMALL);
            let _held = [(); 2].map(|()| p.take(Listener::Network, &key(1)).unwrap());
            assert!(p.take(Listener::Network, &key(1)).is_err());
            let log = p.log_every_minute();
            assert!(tokio::time::timeout(2 * LOG_EVERY, log).await.is_err());
        });
    };
    std::thread::spawn(elsewhere).join().unwrap();
    let p = Places::with(SMALL);
    let places = p.clone();
    let log = tokio::spawn(async move { places.log_every_minute().await });
    let held: Vec<_> = (0..2)
        .map(|_| p.take(Listener::Network, &key(1)).unwrap())
        .collect();
    for _ in 0..3 {
        assert!(p.take(Listener::Network, &key(1)).is_err());
    }
    drop(held);
    tokio::time::sleep(LOG_EVERY - Duration::from_secs(1)).await;
    assert_eq!(lines(), Vec::<String>::new());
    tokio::time::sleep(Duration::from_secs(2)).await;
    let said = lines();
    assert_eq!(said.len(), 1, "{said:?}");
    let most = format!("k1 ({}): 3", AdminFingerprint([1; 32]));
    let counts = ["peak=2 of=6", "peak_of_one_key=2", "refused_one_key=3"];
    for has in counts.into_iter().chain([most.as_str()]) {
        assert!(said[0].contains(has), "{has}: {said:?}");
    }
    tokio::time::sleep(10 * LOG_EVERY).await;
    assert_eq!(lines(), said, "a quiet minute has no line");
    assert!(!log.is_finished());
    log.abort();
}

/// So has one in which a request lacked a permission, a line of its own: how many, and the three
/// callers refused most.
#[tokio::test(start_paused = true)]
async fn a_minute_with_denials_is_logged_once() {
    let (_set, lines) = logged("API requests without the permission");
    let p = Places::with(SMALL);
    let places = p.clone();
    let log = tokio::spawn(async move { places.log_every_minute().await });
    for (i, times) in [(1, 1), (2, 40), (3, 3), (4, 2)] {
        for _ in 0..times {
            p.denied(&key(i));
        }
    }
    tokio::time::sleep(10 * LOG_EVERY).await;
    let said = lines();
    assert_eq!(said.len(), 1, "{said:?}");
    let each = [(2, 40), (3, 3), (4, 2)]
        .map(|(i, n)| format!("k{i} ({}): {n}", AdminFingerprint([i; 32])));
    for has in ["denied=46".into(), each.join(", ")] {
        assert!(said[0].contains(&has), "{has}: {said:?}");
    }
    log.abort();
}
#[cfg(feature = "test-util")]
mod answers;
mod gate;
#[cfg(feature = "test-util")]
mod uids;
