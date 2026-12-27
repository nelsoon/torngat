#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;

use serde_json::json;
use time::OffsetDateTime;

use super::*;
use crate::testing::{Answer, DISCOVERY, Double, ISSUER, KEYS};
use crate::{Algorithm, Refusal, SubjectClaim, Unverified};

mod code;

const ORGANIZATION: Uuid = Uuid::from_u128(7);

fn provider(uid: u128, generation: u64) -> Provider {
    Provider {
        key_source: KeySource::new(Uuid::from_u128(uid), generation),
        issuer: ISSUER.into(),
        audiences: vec!["torngat".into()],
        algorithms: vec![Algorithm::Es256],
        subject_claim: SubjectClaim::Sub,
        groups_claim: None,
        max_token_age: time::Duration::hours(1),
        tokens_not_before: None,
        disabled: false,
    }
}

/// How many places are taken.
fn fetching(keys: &ProviderKeys) -> usize {
    lock(&keys.0.places).taken.len()
}

/// Waits for `done`, with a paused clock too.
async fn until(done: impl Fn() -> bool) {
    while !done() {
        std::thread::sleep(Duration::from_millis(1));
        tokio::task::yield_now().await;
    }
}

/// Name lookups that do not end while the gate is shut, then lead to `address` or nowhere.
#[derive(Clone, Default)]
struct Gate {
    shut: Arc<AtomicBool>,
    begun: Arc<AtomicUsize>,
}

impl Gate {
    fn names(&self, address: Option<SocketAddr>) -> Names {
        let gate = self.clone();
        Names::Fake(Arc::new(move |_, _| {
            gate.begun.fetch_add(1, Ordering::SeqCst);
            while gate.shut.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            address
                .map(|address| vec![address])
                .ok_or(std::io::ErrorKind::NotFound.into())
        }))
    }

    fn shut(&self, shut: bool) {
        self.shut.store(shut, Ordering::SeqCst);
    }

    fn begun(&self) -> usize {
        self.begun.load(Ordering::SeqCst)
    }
}

/// A provider, the keys held of it, and a clock that the test moves.
struct Bench {
    double: Double,
    keys: ProviderKeys,
    now: Instant,
}

impl Bench {
    async fn new() -> Self {
        let double = Double::start().await;
        Self {
            keys: ProviderKeys::for_tests(double.names()),
            double,
            now: Instant::now(),
        }
    }

    fn pass(&mut self, minutes: u32) {
        self.now += MINUTE * minutes;
    }

    fn record<'a>(&'a self, provider: &'a Provider) -> Record<'a> {
        Record {
            provider,
            organization: ORGANIZATION,
            certificate: Some(self.double.ca()),
        }
    }

    /// What a request gets now.
    fn held(&self, provider: &Provider) -> Option<Arc<KeySet>> {
        self.keys.keys(self.record(provider), self.now)
    }

    /// What a request gets now, and one after the fetch that it causes.
    async fn after(&self, provider: &Provider) -> Option<Arc<KeySet>> {
        self.held(provider);
        self.keys.settled().await;
        self.held(provider)
    }

    async fn unknown(&self, provider: &Provider) {
        self.keys.unknown_key(self.record(provider), self.now);
        self.keys.settled().await;
    }

    /// How many key sets were fetched since the last call.
    fn fetches(&self) -> usize {
        let requests = self.double.requests();
        requests.iter().filter(|r| r.contains(KEYS)).count()
    }

    /// The document names another address, with no key; the old one answers as before.
    fn moved_without_keys(&self) {
        let moved = json!({"issuer": ISSUER, "jwks_uri": "https://keys.test/moved"});
        let none = Answer::ok(r#"{"keys": []}"#);
        self.double
            .answer(DISCOVERY, Some(Answer::ok(moved.to_string())));
        self.double.answer("/moved", Some(none));
    }

    fn down(&self, down: bool) {
        let gone = b"HTTP/1.1 503 Down\r\nContent-Length: 0\r\n\r\n".to_vec();
        for path in [DISCOVERY, KEYS] {
            self.double
                .answer(path, down.then(|| Answer::Raw(gone.clone())));
        }
    }
}

#[tokio::test]
async fn the_first_token_waits_for_nothing_and_the_next_one_is_verified() {
    let bench = Bench::new().await;
    let provider = provider(1, 1);
    let now = OffsetDateTime::now_utc();
    let claims = |key: &str| {
        json!({"iss": ISSUER, "aud": "torngat", "sub": key, "iat": now.unix_timestamp() - 5,
            "exp": now.unix_timestamp() + 300})
    };
    let token = bench.double.token(&claims("alice"));
    let judge = |token: &str, keys: &KeySet| {
        let token = Unverified::parse(token.as_bytes())?;
        token.verify(&provider, keys)?.check(now).map(drop)
    };
    assert!(bench.held(&provider).is_none());
    // A second request meanwhile causes no second fetch.
    assert!(bench.held(&provider).is_none());
    let keys = bench.after(&provider).await.unwrap();
    assert_eq!(judge(&token, &keys), Ok(()));
    assert_eq!(bench.fetches(), 1);
    // The provider signs with a new key at once.
    bench.double.rotate("k2");
    let token = bench.double.token(&claims("alice"));
    assert_eq!(judge(&token, &keys), Err(Refusal::UnknownKey));
    bench.unknown(&provider).await;
    assert_eq!(judge(&token, &bench.held(&provider).unwrap()), Ok(()));
    assert_eq!(bench.fetches(), 1);
}

#[test]
fn an_organization_s_providers_are_reached_at_public_addresses_only() {
    let keys = ProviderKeys::new();
    assert_eq!(keys.0.fetcher.reach, Reach::Public);
}

/// By the constructor the program uses, with names that lead to a provider that would answer.
#[tokio::test]
async fn an_organization_s_provider_is_never_fetched_outside_its_reach() {
    let bench = Bench::new().await;
    let here = bench.double.address();
    let public = ([1, 1, 1, 1], 443).into();
    for addresses in [vec![here], vec![here, public]] {
        let names = Names::Fake(Arc::new(move |_, _| Ok(addresses.clone())));
        let keys = ProviderKeys::public(names);
        let provider = provider(1, 1);
        assert!(keys.keys(bench.record(&provider), bench.now).is_none());
        keys.settled().await;
        assert!(keys.keys(bench.record(&provider), bench.now).is_none());
    }
    assert!(bench.double.requests().is_empty());
}

#[tokio::test]
async fn keys_and_the_document_are_fetched_again_after_half_an_hour() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    let requested = |bench: &Bench| -> Vec<bool> {
        let requests = bench.double.requests();
        requests.iter().map(|r| r.contains(DISCOVERY)).collect()
    };
    bench.after(&provider).await.unwrap();
    assert_eq!(requested(&bench), [true, false]);
    bench.pass(29);
    bench.after(&provider).await.unwrap();
    assert!(requested(&bench).is_empty());
    for _ in 0..3 {
        bench.pass(61);
        bench.double.rotate("next");
        // Nobody asked for an hour: not before the provider was asked again.
        assert!(bench.held(&provider).is_none());
        bench.keys.settled().await;
        assert_eq!(bench.held(&provider).unwrap().len(), 1);
        assert_eq!(requested(&bench), [true, false]);
    }
}

#[test]
fn a_refresh_is_due_from_30_to_36_minutes() {
    let ages: HashSet<_> = (0..200).map(|_| refresh_age()).collect();
    let due = MINUTE * 30..MINUTE * 36;
    assert!(ages.iter().all(|age| due.contains(age)));
    assert!(ages.len() > 50);
}

/// A key that is not held may still come while a fetch runs or waits, and not once the provider has
/// answered: until the next fetch, one that is not there then is taken for made up.
#[tokio::test]
async fn an_unknown_key_may_come_until_the_provider_has_answered() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    let may_come = |bench: &Bench| bench.keys.unknown_key(bench.record(&provider), bench.now);
    assert!(may_come(&bench), "a fetch begins");
    assert!(may_come(&bench), "and runs");
    bench.keys.settled().await;
    assert!(!may_come(&bench));
    bench.now += Duration::from_secs(59);
    assert!(!may_come(&bench));
    bench.down(true);
    bench.now += Duration::from_secs(1);
    assert!(may_come(&bench));
    bench.keys.settled().await;
    assert!(may_come(&bench), "it failed");
    bench.pass(1);
    assert!(may_come(&bench));
    bench.keys.settled().await;
    bench.down(false);
    bench.pass(1);
    assert!(may_come(&bench), "the next one waits two minutes");
    bench.pass(1);
    assert!(may_come(&bench));
    bench.keys.settled().await;
    assert!(!may_come(&bench));
}

#[tokio::test]
async fn unknown_key_ids_cost_one_fetch_a_minute() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    assert_eq!(bench.fetches(), 1);
    for minute in 0..3 {
        for _ in 0..5 {
            bench.unknown(&provider).await;
        }
        assert_eq!(bench.fetches(), 1, "minute {minute}");
        bench.now += Duration::from_secs(59);
        bench.unknown(&provider).await;
        assert_eq!(bench.fetches(), 0, "minute {minute}");
        bench.now += Duration::from_secs(1);
    }
    // While a failure is recent they cost none, and the keys stay.
    bench.down(true);
    bench.unknown(&provider).await;
    bench.fetches();
    for wait in [1, 2, 4, 8, 15, 15] {
        bench.now += MINUTE * wait - Duration::from_secs(1);
        bench.unknown(&provider).await;
        assert_eq!(bench.double.requests().len(), 0, "{wait}");
        bench.now += Duration::from_secs(1);
        bench.unknown(&provider).await;
        assert_eq!(bench.double.requests().len(), 1, "{wait}");
        assert!(bench.held(&provider).is_some());
    }
}

#[tokio::test]
async fn a_new_generation_never_answers_with_the_old_keys() {
    let mut bench = Bench::new().await;
    let (old, new) = (provider(1, 1), provider(1, 2));
    bench.after(&old).await.unwrap();
    bench.down(true);
    assert!(bench.after(&new).await.is_none());
    // A request that read the record before the change brings nothing back, and fetches nothing.
    bench.down(false);
    bench.pass(1);
    bench.double.requests();
    assert!(bench.after(&old).await.is_none());
    bench.unknown(&old).await;
    assert!(bench.double.requests().is_empty());
    assert_eq!(bench.after(&new).await.unwrap().source, new.key_source);
}

/// The keys a fetch brings are of the generation its record had when it began, not of the one the
/// record has when it ends.
#[tokio::test]
async fn keys_fetched_across_a_new_generation_are_thrown_away() {
    let bench = Bench::new().await;
    let (old, new) = (provider(1, 1), provider(1, 2));
    // The old generation's fetch waits in its name lookup.
    let (go, wait) = mpsc::channel::<()>();
    let (wait, address) = (Mutex::new(wait), bench.double.address());
    let names = Names::Fake(Arc::new(move |_, _| {
        let _ = wait.lock().unwrap().recv();
        Ok(vec![address])
    }));
    let bench = Bench {
        keys: ProviderKeys::for_tests(names),
        ..bench
    };
    assert!(bench.held(&old).is_none());
    // The organization's place is taken, so the new generation has no fetch yet.
    assert!(bench.held(&new).is_none());
    assert_eq!(fetching(&bench.keys), 1);
    drop(go);
    while fetching(&bench.keys) > 0 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(bench.fetches(), 1);
    assert!(bench.held(&new).is_none());
    bench.keys.settled().await;
    assert_eq!(bench.held(&new).unwrap().source, new.key_source);
    assert_eq!(bench.fetches(), 1);
}

#[tokio::test]
async fn a_provider_enabled_again_never_uses_the_old_keys() {
    let bench = Bench::new().await;
    let provider = provider(1, 1);
    let disabled = Provider {
        disabled: true,
        ..provider.clone()
    };
    bench.after(&provider).await.unwrap();
    bench.down(true);
    assert_eq!(bench.fetches(), 1);
    assert!(bench.after(&disabled).await.is_none());
    bench.unknown(&disabled).await;
    assert!(bench.double.requests().is_empty());
    assert!(bench.after(&provider).await.is_none());
}

#[tokio::test]
async fn keys_are_not_used_past_a_day() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    bench.down(true);
    // In use all the time: the provider is tried again and again.
    for minutes in (10..24 * 60).step_by(10) {
        bench.pass(10);
        assert!(bench.held(&provider).is_some(), "{minutes}");
        bench.keys.settled().await;
    }
    bench.pass(10);
    assert!(bench.held(&provider).is_none());
    bench.down(false);
    bench.pass(15);
    assert!(bench.after(&provider).await.is_some());
}

#[tokio::test]
async fn keys_nobody_used_for_hours_wait_for_the_provider() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    bench.pass(300);
    // The provider removed the key meanwhile: it is not used again.
    bench
        .double
        .answer(KEYS, Some(Answer::ok(r#"{"keys": []}"#)));
    assert!(bench.held(&provider).is_none());
    bench.keys.settled().await;
    assert!(bench.held(&provider).unwrap().is_empty());
}

/// The provider moved its key set and dropped a key there; the old address still lists it.
#[tokio::test]
async fn moved_keys_are_followed_at_the_next_refresh_and_a_dropped_one_goes() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    let first = bench.after(&provider).await.unwrap();
    assert_eq!(first.len(), 1);
    bench.moved_without_keys();
    bench.pass(29);
    assert_eq!(bench.after(&provider).await.unwrap().len(), 1);
    bench.pass(7);
    assert!(bench.after(&provider).await.unwrap().is_empty());
}

/// Keys in use never run out while the provider answers, however the requests fall.
#[tokio::test]
async fn a_provider_in_use_always_has_keys() {
    let mut bench = Bench::new().await;
    for (uid, first, every) in (4..24).map(|n| (n.into(), 0, n)).chain([(1, 3, 10)]) {
        let provider = provider(uid, 1);
        bench.after(&provider).await.unwrap();
        bench.pass(first);
        for _ in 0..200 / every {
            assert!(bench.held(&provider).is_some(), "every {every} minutes");
            bench.keys.settled().await;
            bench.pass(every);
        }
    }
}

#[tokio::test]
async fn a_fetch_that_runs_over_the_hour_keeps_the_keys_until_it_ends() {
    let (gate, mut bench) = (Gate::default(), Bench::new().await);
    bench.keys = ProviderKeys::for_tests(gate.names(Some(bench.double.address())));
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    bench.pass(59);
    gate.shut(true);
    assert!(bench.held(&provider).is_some());
    bench.pass(2);
    assert!(bench.held(&provider).is_some());
    bench.double.rotate("k2");
    gate.shut(false);
    bench.keys.settled().await;
    assert!(bench.held(&provider).unwrap().get("k2").is_some());
    // One begun after the hour keeps nothing.
    bench.pass(61);
    gate.shut(true);
    assert!(bench.held(&provider).is_none());
    bench.now += Duration::from_secs(5);
    assert!(bench.held(&provider).is_none());
    gate.shut(false);
    bench.keys.settled().await;
    assert!(bench.held(&provider).is_some());
}

#[tokio::test]
async fn a_failure_an_hour_ago_does_not_keep_old_keys() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    bench.down(true);
    bench.pass(40);
    assert!(bench.after(&provider).await.is_some());
    bench.down(false);
    bench.pass(60);
    assert!(bench.held(&provider).is_some());
    bench.keys.settled().await;
    // Again, and then nobody asks for more than an hour.
    bench.down(true);
    bench.pass(40);
    assert!(bench.after(&provider).await.is_some());
    bench.pass(61);
    assert!(bench.held(&provider).is_none());
}

/// Another provider of the organization is being fetched: that says nothing about this one's keys.
#[tokio::test]
async fn an_organization_s_own_place_is_no_reason_to_keep_old_keys() {
    let (gate, mut bench) = (Gate::default(), Bench::new().await);
    bench.keys = ProviderKeys::for_tests(gate.names(Some(bench.double.address())));
    let (one, other) = (provider(1, 1), provider(2, 1));
    bench.after(&one).await.unwrap();
    bench.pass(50);
    gate.shut(true);
    assert!(bench.held(&other).is_none());
    assert!(bench.held(&one).is_some());
    bench.pass(11);
    assert!(bench.held(&one).is_none());
    assert!(bench.held(&one).is_none());
    gate.shut(false);
    bench.keys.settled().await;
    // The next use tries again, with no wait.
    assert!(bench.after(&one).await.is_some());
}

/// All places are others': their doing must not end this organization's sign-ins.
#[tokio::test]
async fn keys_are_kept_for_a_day_while_others_have_all_places() {
    let (gate, mut bench) = (Gate::default(), Bench::new().await);
    bench.keys = ProviderKeys::for_tests(gate.names(Some(bench.double.address())));
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    gate.shut(true);
    for other in 100..108 {
        let theirs = self::provider(other, 1);
        let record = Record {
            organization: Uuid::from_u128(other),
            ..bench.record(&theirs)
        };
        assert!(bench.keys.keys(record, bench.now).is_none());
    }
    assert_eq!(fetching(&bench.keys), 8);
    bench.pass(61);
    assert!(bench.held(&provider).is_some());
    bench.pass(24 * 60 - 62);
    assert!(bench.held(&provider).is_some());
    bench.pass(1);
    assert!(bench.held(&provider).is_none());
    gate.shut(false);
    until(|| fetching(&bench.keys) == 0).await;
}

/// The program's own clock is paused here, and moved by hand; the providers' ages stay at zero.
#[tokio::test(start_paused = true)]
async fn an_organization_that_holds_its_place_too_long_waits_for_the_next() {
    let gate = Gate::default();
    let keys = ProviderKeys::for_tests(gate.names(None));
    let now = Instant::now();
    let ask = |uid: u128, generation: u64, organization: u128| {
        let provider = provider(uid, generation);
        let record = Record {
            provider: &provider,
            organization: Uuid::from_u128(organization),
            certificate: None,
        };
        let before = lock(&keys.0.held).fetches;
        assert!(keys.keys(record, now).is_none());
        lock(&keys.0.held).fetches > before
    };
    let seconds = |n| tokio::time::advance(Duration::from_secs(n));
    // `ask` was given a place: its lookup takes so long.
    let hold = async |n: u64| {
        let begun = gate.begun();
        gate.shut(true);
        until(|| gate.begun() > begun).await;
        seconds(n).await;
        gate.shut(false);
        until(|| fetching(&keys) == 0).await;
    };
    gate.shut(true);
    assert!(ask(1, 1, 1));
    hold(40).await;
    // Neither another provider nor a new generation gets it a place; another organization has its own.
    let refused = || !ask(2, 1, 1) && !ask(1, 2, 1);
    assert!(refused());
    gate.shut(true);
    assert!(ask(3, 1, 2));
    hold(9).await;
    seconds(280 - 9 - 1).await;
    assert!(refused());
    seconds(1).await;
    gate.shut(true);
    assert!(ask(2, 1, 1));
    // Not 7 times as long: 15 minutes at most.
    hold(1_000).await;
    seconds(15 * 60 - 1).await;
    assert!(refused());
    assert_eq!(lock(&keys.0.places).refused.len(), 1);
    // A fetch cut off at its own end costs nothing, nor a lookup that ends soon after.
    gate.shut(true);
    assert!(ask(3, 2, 2));
    hold(11).await;
    gate.shut(true);
    assert!(ask(3, 4, 2));
    hold(14).await;
    gate.shut(true);
    assert!(ask(3, 5, 2));
    // What is over goes when another is refused.
    hold(16).await;
    let places = lock(&keys.0.places);
    assert!(places.refused.keys().eq([&Uuid::from_u128(2)]));
}

/// A fetch that panics is a failed one: its provider is tried again, and its place is free.
#[tokio::test]
async fn a_fetch_that_breaks_is_a_failed_fetch() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    let place = bench.keys.0.place(ORGANIZATION).unwrap();
    let running = Running {
        number: 1,
        began: bench.now,
    };
    {
        let mut held = lock(&bench.keys.0.held);
        held.entry(&provider, bench.now).unwrap().running = Some(running);
    }
    let broken = async move {
        let _place = place;
        std::iter::empty().next().unwrap()
    };
    let inner = bench.keys.0.clone();
    inner.follow(provider.key_source, running, broken);
    bench.keys.settled().await;
    assert_eq!(fetching(&bench.keys), 0);
    assert!(bench.after(&provider).await.is_none());
    assert_eq!(bench.fetches(), 0);
    bench.pass(1);
    assert!(bench.after(&provider).await.is_some());
}

#[tokio::test]
async fn an_unknown_key_is_looked_for_where_the_document_says_now() {
    let bench = Bench::new().await;
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    bench.moved_without_keys();
    bench.unknown(&provider).await;
    assert!(bench.held(&provider).unwrap().is_empty());
}

/// What the program logs.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        lock(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// The log of this thread, at every level, while what comes with it is held.
    fn begin() -> (Self, (tracing::Dispatch, tracing::subscriber::DefaultGuard)) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        // With one subscriber in the process, `tracing` asks only the thread that first reaches a log
        // line whether the line is wanted, and keeps the answer for all. With two it asks both.
        let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        (log, (second, tracing::subscriber::set_default(subscriber)))
    }
}

/// The log says which step failed; neither it nor the error's text has anything of an answer.
#[tokio::test]
async fn a_failed_fetch_is_logged_by_its_step_and_with_nothing_of_the_answer() {
    let (log, _logged) = Log::begin();
    // Another test's failed fetch, on a thread without a subscriber, reaches the log line first.
    let elsewhere = || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        runtime.unwrap().block_on(async {
            let bench = Bench::new().await;
            bench.double.answer(DISCOVERY, Some(Answer::ok("{}")));
            assert!(bench.after(&provider(1, 1)).await.is_none());
        });
    };
    std::thread::spawn(elsewhere).join().unwrap();
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    let raw = |text: &str| Some(Answer::Raw(text.as_bytes().to_vec()));
    for (answer, why) in [
        (
            raw("HTTP/1.1 418 Canary\r\nCanary: canary\r\n\r\n"),
            "a status other than 200",
        ),
        (raw("canary canary canary\r\n\r\n"), "not an HTTP answer"),
        (
            raw("HTTP/1.1 200 OK\r\nContent-Encoding: canary\r\n\r\n"),
            "an encoded document",
        ),
        (
            Some(Answer::ok(r#"{"issuer": "canary"}"#)),
            "not the issuer's discovery document",
        ),
    ] {
        bench.double.answer(DISCOVERY, answer);
        bench.pass(15);
        assert!(bench.after(&provider).await.is_none());
        let line = String::from_utf8(std::mem::take(&mut *lock(&log.0))).unwrap();
        let ours: Vec<_> = line
            .lines()
            .filter(|l| l.contains("no keys fetched"))
            .collect();
        assert_eq!(ours.len(), 1, "{line}");
        assert!(ours[0].contains(why), "{line}");
        assert!(ours[0].contains(&provider.key_source.provider.to_string()));
        assert!(!line.to_lowercase().contains("canary"), "{line}");
    }
    // A certificate for other names: the TLS library's own text would list them.
    let here = bench.double.address();
    bench.keys = ProviderKeys::for_tests(Names::Fake(Arc::new(move |_, _| Ok(vec![here]))));
    let elsewhere = Provider {
        issuer: "https://other.test".into(),
        ..provider
    };
    assert!(bench.after(&elsewhere).await.is_none());
    let line = String::from_utf8(std::mem::take(&mut *lock(&log.0))).unwrap();
    assert!(line.contains("TLS failed"), "{line}");
    assert!(!line.contains("idp.test"), "{line}");
}

/// Not only when room is needed.
#[tokio::test]
async fn providers_unused_for_a_day_are_dropped() {
    let mut bench = Bench::new().await;
    bench.after(&provider(1, 1)).await.unwrap();
    bench.pass(1);
    bench.after(&provider(2, 1)).await.unwrap();
    bench.pass(24 * 60 - 1);
    bench.after(&provider(3, 1)).await.unwrap();
    let held = lock(&bench.keys.0.held);
    let uids: HashSet<_> = held.providers.keys().map(Uuid::as_u128).collect();
    assert_eq!(uids, HashSet::from([2, 3]));
}

/// Eight name lookups that do not end: their fetches have given up, their places are still taken.
#[tokio::test(flavor = "multi_thread")]
async fn one_organization_holds_one_fetch_place() {
    let (go, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let started = Arc::new(Mutex::new(0));
    let count = started.clone();
    let names = Names::Fake(Arc::new(move |_, _| {
        *count.lock().unwrap() += 1;
        let _ = wait.lock().unwrap().recv();
        Err(std::io::ErrorKind::NotFound.into())
    }));
    let mut fetcher = Fetcher::new(Reach::Loopback, names);
    fetcher.step = Duration::from_millis(50);
    let keys = ProviderKeys::with(fetcher);
    let now = Instant::now();
    let ask = |uid: u128, organization: u128, now| {
        let provider = provider(uid, 1);
        let record = Record {
            provider: &provider,
            organization: Uuid::from_u128(organization),
            certificate: None,
        };
        assert!(keys.keys(record, now).is_none());
    };
    let lookups = async |expected: usize| {
        keys.settled().await;
        // A lookup that should not have begun would show by now.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*started.lock().unwrap(), expected);
    };
    // Two providers of one organization: one place.
    ask(1, 1, now);
    ask(2, 1, now);
    lookups(1).await;
    // The fetch has given up, its lookup has not ended.
    ask(1, 1, now + HOUR);
    ask(2, 1, now + HOUR);
    lookups(1).await;
    for organization in 2..=20 {
        ask(100 + organization, organization, now);
    }
    lookups(8).await;
    assert_eq!(fetching(&keys), 8);
    drop(go);
    while fetching(&keys) > 0 {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    ask(2, 1, now + HOUR);
    lookups(9).await;
}

#[test]
fn at_most_1024_providers_are_held_and_the_least_used_goes() {
    let mut held = Held::default();
    let now = Instant::now();
    let later = now + MINUTE;
    let limit = u128::try_from(MAX_PROVIDERS).unwrap();
    for uid in 0..limit {
        held.entry(&provider(uid, 1), if uid == 9 { now } else { later });
    }
    held.entry(&provider(limit, 1), later);
    assert_eq!(held.providers.len(), MAX_PROVIDERS);
    assert!(!held.providers.contains_key(&Uuid::from_u128(9)));
    // A day later, all that nobody used go at once.
    held.entry(&provider(limit + 1, 1), later + DAY);
    assert_eq!(held.providers.len(), 1);
}
