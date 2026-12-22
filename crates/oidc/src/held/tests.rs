#![allow(clippy::unwrap_used)]

use std::sync::mpsc;

use serde_json::json;
use time::OffsetDateTime;

use super::*;
use crate::testing::{Answer, DISCOVERY, Double, ISSUER, KEYS};
use crate::{Algorithm, Refusal, SubjectClaim, Unverified};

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
    lock(&keys.0.places).len()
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
            ca: Some(self.double.ca()),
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
async fn keys_are_fetched_again_every_hour_and_the_document_every_day() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    assert_eq!(bench.double.requests().len(), 2);
    bench.pass(53);
    bench.after(&provider).await.unwrap();
    assert_eq!(bench.double.requests().len(), 0);
    let (mut sets, mut documents) = (0, 0);
    for _ in 0..22 {
        bench.pass(61);
        bench.double.rotate("next");
        // Nobody asked for an hour: not before the provider was asked again.
        assert!(bench.held(&provider).is_none());
        bench.keys.settled().await;
        assert_eq!(bench.held(&provider).unwrap().len(), 1);
        for request in bench.double.requests() {
            sets += usize::from(request.contains(KEYS));
            documents += usize::from(request.contains(DISCOVERY));
        }
    }
    assert_eq!((sets, documents), (22, 0));
    bench.pass(61);
    bench.after(&provider).await.unwrap();
    assert_eq!(bench.double.requests().len(), 2);
}

#[test]
fn a_refresh_comes_within_the_last_tenth_of_the_hour() {
    let ages: HashSet<_> = (0..200).map(|_| refresh_age()).collect();
    assert!(ages.iter().all(|age| (MINUTE * 54..=HOUR).contains(age)));
    assert!(ages.len() > 50);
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

#[tokio::test]
async fn keys_that_moved_are_found_after_a_failed_fetch() {
    let mut bench = Bench::new().await;
    let provider = provider(1, 1);
    bench.after(&provider).await.unwrap();
    bench.down(true);
    let moved = json!({"issuer": ISSUER, "jwks_uri": "https://keys.test/moved"});
    let (moved, none) = (Answer::ok(moved.to_string()), Answer::ok(r#"{"keys": []}"#));
    bench.double.answer(DISCOVERY, Some(moved));
    bench.double.answer("/moved", Some(none));
    bench.pass(60);
    assert_eq!(bench.after(&provider).await.unwrap().len(), 1);
    bench.pass(1);
    assert!(bench.after(&provider).await.unwrap().is_empty());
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
            ca: None,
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
