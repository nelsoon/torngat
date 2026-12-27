//! The exchange of a code for an ID token.

use super::*;
use crate::code::{Code, CodeError};
use crate::fetch::MAX_DOCUMENT_BYTES;

const TOKEN: &str = "/token";
const CODE: Code<'_> = Code {
    client_id: "web client",
    client_secret: "s3cret&code=other",
    code: "4/the+code",
    code_verifier: "the-verifier",
    redirect_uri: "https://signin.example.com/sso/acme/google",
};

/// The discovery document, with `endpoint` and the `ways` in which it takes a secret.
fn document(endpoint: &str, ways: &[&str]) -> Option<Answer> {
    let document = json!({
        "issuer": ISSUER, "jwks_uri": format!("https://keys.test{KEYS}"),
        "token_endpoint": endpoint, "token_endpoint_auth_methods_supported": ways,
    });
    Some(Answer::ok(document.to_string()))
}

fn raw(head: &str, body: &str) -> Option<Answer> {
    let length = body.len();
    let answer = format!("HTTP/1.1 {head}\r\nContent-Length: {length}\r\n\r\n{body}");
    Some(Answer::Raw(answer.into_bytes()))
}

impl Bench {
    /// One whose provider exchanges codes at `https://keys.test/token`, with its keys.
    async fn with_codes(provider: &Provider) -> (Self, Arc<KeySet>) {
        let bench = Self::new().await;
        let endpoint = format!("https://keys.test{TOKEN}");
        let ways = ["client_secret_basic", "client_secret_post"];
        bench.double.answer(DISCOVERY, document(&endpoint, &ways));
        let keys = bench.after(provider).await.unwrap();
        assert!(keys.exchanges_codes());
        bench.double.requests();
        (bench, keys)
    }

    async fn redeem(&self, provider: &Provider, keys: &KeySet) -> Result<String, CodeError> {
        let given = self.keys.id_token(self.record(provider), keys, &CODE, ());
        given.await.map(|token| token.expose().to_owned())
    }
}

#[tokio::test]
async fn a_code_is_exchanged_with_the_secret_in_the_form() {
    let provider = provider(1, 1);
    let (bench, keys) = Bench::with_codes(&provider).await;
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let seen = bodies.clone();
    bench.double.answers_by(move |_, path, body| {
        lock(&seen).push(body.to_owned());
        (path == TOKEN).then(|| Answer::ok(r#"{"id_token": "a.b.c"}"#))
    });
    let given = bench.redeem(&provider, &keys).await;
    assert_eq!(given.as_deref(), Ok("a.b.c"));
    let form = "grant_type=authorization_code&code=4%2Fthe%2Bcode&\
                redirect_uri=https%3A%2F%2Fsignin.example.com%2Fsso%2Facme%2Fgoogle&\
                client_id=web%20client&client_secret=s3cret%26code%3Dother&\
                code_verifier=the-verifier";
    assert_eq!(*lock(&bodies), [form]);
    // Nothing of the form is in the address or a header.
    let head = format!(
        "POST {TOKEN} HTTP/1.1\r\nhost: keys.test\r\nuser-agent: torngat\r\n\
         accept-encoding: identity\r\naccept: application/json\r\n\
         content-type: application/x-www-form-urlencoded\r\ncontent-length: {}\r\n\r\n",
        form.len()
    );
    assert_eq!(bench.double.requests(), [head]);
}

#[tokio::test]
async fn only_the_id_token_is_kept() {
    let provider = provider(1, 1);
    let (bench, keys) = Bench::with_codes(&provider).await;
    let answer = r#"{"access_token": "canary", "id_token": "a.b.c", "refresh_token": "canary",
        "token_type": "Bearer", "more": {"id_token": "canary"}}"#;
    bench.double.answer(TOKEN, Some(Answer::ok(answer)));
    let given = bench
        .keys
        .id_token(bench.record(&provider), &keys, &CODE, ());
    let given = given.await.unwrap();
    assert_eq!(given.expose(), "a.b.c");
    assert_eq!(format!("{given:?}"), "IdToken(<redacted>)");
    assert_eq!(format!("{CODE:?}"), "Code(<redacted>)");
}

/// The answer's status, length and form; each is asked for once, whatever comes.
#[tokio::test]
async fn a_code_is_tried_once() {
    use CodeError::{Client, NoToken, Refused, Unreachable};
    let provider = provider(1, 1);
    let (bench, keys) = Bench::with_codes(&provider).await;
    let good = r#"{"id_token": "a.b.c"}"#;
    let long = |to: usize| Some(Answer::ok(good.to_owned() + &" ".repeat(to - good.len())));
    let grant = r#"{"error": "invalid_grant", "error_description": "it was used"}"#;
    let long_grant = grant.to_owned() + &" ".repeat(MAX_DOCUMENT_BYTES);
    for (answer, want) in [
        (long(MAX_DOCUMENT_BYTES), Ok("a.b.c".to_owned())),
        (long(MAX_DOCUMENT_BYTES + 1), Err(NoToken)),
        (raw("400 Bad Request", grant), Err(Refused)),
        (raw("401 Unauthorized", grant), Err(Refused)),
        // A deleted secret, as a 400 and as a 401: nobody's code is at fault.
        (
            raw("401 Unauthorized", r#"{"error": "invalid_client"}"#),
            Err(Client),
        ),
        (
            raw("400 Bad Request", r#"{"error": "invalid_client"}"#),
            Err(Client),
        ),
        (
            raw("400 Bad Request", r#"{"error": "Invalid_Grant"}"#),
            Err(Client),
        ),
        (
            raw("400 Bad Request", r#"{"error": ["invalid_grant"]}"#),
            Err(Client),
        ),
        (raw("400 Bad Request", "invalid_grant"), Err(Client)),
        (raw("400 Bad Request", &long_grant), Err(Client)),
        (raw("400 Bad Request", ""), Err(Client)),
        (raw("400 Bad Request", good), Err(Client)),
        (raw("401 Unauthorized", good), Err(Client)),
        (
            Some(Answer::Raw(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 99\r\n\r\n{".to_vec(),
            )),
            Err(Unreachable),
        ),
        (
            raw("400 Bad Request\r\nContent-Encoding: gzip", grant),
            Err(Client),
        ),
        // Not one of the RFC's: only its word for the code is taken.
        (raw("403 Forbidden", grant), Err(Refused)),
        (
            raw("403 Forbidden", r#"{"error": "invalid_client"}"#),
            Err(NoToken),
        ),
        (raw("403 Forbidden", ""), Err(NoToken)),
        (raw("403 Forbidden", good), Err(NoToken)),
        (raw("404 Not Found", grant), Err(NoToken)),
        (raw("429 Too Many Requests", good), Err(NoToken)),
        (raw("503 Service Unavailable", good), Err(NoToken)),
        (raw("200 OK\r\nContent-Encoding: gzip", good), Err(NoToken)),
        (Some(Answer::ok("{}")), Err(NoToken)),
        (Some(Answer::ok(r#"{"id_token": null}"#)), Err(NoToken)),
        (Some(Answer::ok(r#"{"id_token": ["a"]}"#)), Err(NoToken)),
        (
            Some(Answer::ok(r#"{"id_token": "a", "id_token": "b"}"#)),
            Err(NoToken),
        ),
        (Some(Answer::ok("a.b.c")), Err(NoToken)),
        // The connection closed with no answer, and in the middle of one.
        (Some(Answer::Raw(Vec::new())), Err(Unreachable)),
        (
            Some(Answer::Raw(
                b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{".to_vec(),
            )),
            Err(Unreachable),
        ),
    ] {
        bench.double.answer(TOKEN, answer.clone());
        let given = bench.redeem(&provider, &keys).await;
        assert_eq!(given, want, "{answer:?}");
        assert_eq!(bench.double.requests().len(), 1, "{answer:?}");
    }
}

/// Not to its own host either, with a body that would do.
#[tokio::test]
async fn the_token_request_follows_no_redirect() {
    let provider = provider(1, 1);
    let (bench, keys) = Bench::with_codes(&provider).await;
    for status in [301, 302, 303, 307, 308] {
        let head = format!("{status} Moved\r\nLocation: https://keys.test/moved");
        bench
            .double
            .answer(TOKEN, raw(&head, r#"{"id_token": "a.b.c"}"#));
        let given = bench.redeem(&provider, &keys).await;
        assert_eq!(given, Err(CodeError::NoToken), "{status}");
        let requests = bench.double.requests();
        assert_eq!(requests.len(), 1, "{status}");
        assert!(requests[0].starts_with("POST /token "), "{status}");
    }
}

#[tokio::test]
async fn an_exchange_of_a_code_ends_in_time() {
    let provider = provider(1, 1);
    let (bench, keys) = Bench::with_codes(&provider).await;
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{";
    // No head; then a body that never ends.
    // Seconds, for a loaded machine: the connection and TLS are within them.
    for (stalled, step, total) in [(&b""[..], 1, 60), (&head[..], 60, 2)] {
        let mut fetcher = Fetcher::new(Reach::Loopback, bench.double.names());
        fetcher.step = Duration::from_secs(step);
        fetcher.total = Duration::from_secs(total);
        let quick = ProviderKeys::with(fetcher);
        let answer = Answer::Stall(stalled.to_vec());
        bench.double.answer(TOKEN, Some(answer));
        let given = quick.id_token(bench.record(&provider), &keys, &CODE, ());
        let given = tokio::time::timeout(Duration::from_secs(20), given).await;
        assert_eq!(given.unwrap().map(drop), Err(CodeError::Unreachable));
        assert_eq!(bench.double.requests().len(), 1);
    }
}

/// Not only for the name lookup: whoever counts the requests that run counts by it.
#[tokio::test]
async fn an_exchange_of_a_code_keeps_its_place_to_its_end() {
    let provider = provider(1, 1);
    let (bench, keys) = Bench::with_codes(&provider).await;
    bench.double.answer(TOKEN, Some(Answer::Stall(Vec::new())));
    let place = Arc::new(());
    {
        let mut given = std::pin::pin!(bench.keys.id_token(
            bench.record(&provider),
            &keys,
            &CODE,
            place.clone()
        ));
        // The request has arrived, so its name was looked up, and the answer does not come.
        let waited = tokio::time::timeout(Duration::from_secs(4), async {
            while bench.double.requests().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        tokio::select! {
            _ = &mut given => panic!("no answer was given"),
            waited = waited => waited.unwrap(),
        }
        // The lookup's thread may still be ending: only what stays after it counts.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(Arc::strong_count(&place), 2);
    }
    assert_eq!(Arc::strong_count(&place), 1);
}

/// A provider without one that can be used has its keys all the same: its people sign in as before.
#[tokio::test]
async fn a_token_endpoint_is_used_only_where_a_fetch_may_go() {
    let post = &["client_secret_post"][..];
    let good = "https://keys.test/token";
    let provider = provider(1, 1);
    for (endpoint, ways) in [
        ("http://keys.test/token", post),
        ("https://keys.test:8443/token", post),
        ("https://user:word@keys.test/token", post),
        ("https://keys.test/token#x", post),
        ("/token", post),
        ("", post),
        (good, &[]),
        (good, &["client_secret_basic", "private_key_jwt"]),
    ] {
        let bench = Bench::new().await;
        bench.double.answer(DISCOVERY, document(endpoint, ways));
        let keys = bench.after(&provider).await.unwrap();
        assert_eq!(keys.len(), 1, "{endpoint} {ways:?}");
        assert!(!keys.exchanges_codes(), "{endpoint} {ways:?}");
        bench.double.requests();
        let given = bench.redeem(&provider, &keys).await;
        assert_eq!(given, Err(CodeError::NoEndpoint));
        assert!(bench.double.requests().is_empty());
    }
    // A document that says nothing of it, and one that names an endpoint and not how it takes a secret.
    let bench = Bench::new().await;
    assert!(!bench.after(&provider).await.unwrap().exchanges_codes());
    let bench = Bench::new().await;
    let no_ways = json!({
        "issuer": ISSUER, "jwks_uri": format!("https://keys.test{KEYS}"), "token_endpoint": good,
    });
    bench
        .double
        .answer(DISCOVERY, Some(Answer::ok(no_ways.to_string())));
    let keys = bench.after(&provider).await.unwrap();
    assert_eq!(keys.len(), 1);
    assert!(!keys.exchanges_codes());
}

/// The endpoint's name is looked up and checked at the exchange, whatever the keys' was.
#[tokio::test]
async fn a_private_address_is_refused_for_the_token_endpoint() {
    let provider = provider(1, 1);
    let (bench, keys) = Bench::with_codes(&provider).await;
    for (reach, address) in [
        (Reach::Public, [10, 0, 0, 1]),
        (Reach::Public, [169, 254, 169, 254]),
        (Reach::Public, bench_address(&bench)),
        (Reach::Loopback, [0, 0, 0, 0]),
    ] {
        let to = SocketAddr::from((address, bench.double.address().port()));
        let names = Names::Fake(Arc::new(move |host, _| {
            assert_eq!(host, "keys.test");
            Ok(vec![to])
        }));
        let other = ProviderKeys::with(Fetcher::new(reach, names));
        let given = other.id_token(bench.record(&provider), &keys, &CODE, ());
        assert_eq!(given.await.map(drop), Err(CodeError::Unreachable), "{to}");
        assert!(bench.double.requests().is_empty());
    }
}

/// Where the double listens.
fn bench_address(bench: &Bench) -> [u8; 4] {
    match bench.double.address() {
        SocketAddr::V4(address) => address.ip().octets(),
        SocketAddr::V6(_) => unreachable!("it listens on IPv4"),
    }
}

/// The endpoint came from a document that was believed for one record, with one certificate.
#[tokio::test]
async fn a_code_goes_only_where_its_own_record_s_keys_came_from() {
    let own = provider(1, 1);
    let (bench, keys) = Bench::with_codes(&own).await;
    let disabled = Provider {
        disabled: true,
        ..own.clone()
    };
    for other in [provider(2, 1), provider(1, 2), disabled] {
        let given = bench.redeem(&other, &keys).await;
        assert_eq!(given, Err(CodeError::NoEndpoint));
    }
    assert!(bench.double.requests().is_empty());
    // The record's certificate is the only one trusted here too.
    let another = Double::start().await;
    let record = Record {
        certificate: Some(another.ca()),
        ..bench.record(&own)
    };
    let given = bench.keys.id_token(record, &keys, &CODE, ()).await;
    assert_eq!(given.map(drop), Err(CodeError::Unreachable));
    assert!(bench.double.requests().is_empty());
}

/// Neither what was sent, which a provider may repeat, nor anything else of its answer.
#[tokio::test]
async fn a_failed_exchange_is_logged_with_nothing_of_the_form_or_the_answer() {
    let (log, _logged) = Log::begin();
    let provider = provider(1, 1);
    let (bench, keys) = Bench::with_codes(&provider).await;
    let echo = r#"{"error": "canary", "error_description": "s3cret&code=other 4/the+code"}"#;
    for (answer, why) in [
        (
            raw("400 Canary", echo),
            "a refusal other than invalid_grant",
        ),
        (
            raw("401 Canary\r\nWWW-Authenticate: canary", echo),
            "a refusal other than invalid_grant",
        ),
        (
            raw("400 Canary", &echo.replacen("canary", "invalid_grant", 1)),
            "why=\"invalid_grant\"",
        ),
        (
            raw("400 Canary", r#"{"canary": 1}"#),
            "a refusal that does not say why",
        ),
        (
            raw("403 Canary\r\nContent-Encoding: canary", echo),
            "a refusal that does not say why",
        ),
        (raw("418 Canary", echo), "a status other than 200"),
        (raw("200 OK", echo), "no ID token in the answer"),
        (Some(Answer::ok(r#""canary"#)), "no ID token in the answer"),
    ] {
        bench.double.answer(TOKEN, answer);
        lock(&log.0).clear();
        let error = bench.redeem(&provider, &keys).await.unwrap_err();
        let line = String::from_utf8(std::mem::take(&mut *lock(&log.0))).unwrap();
        let of_ours = |l: &&str| l.contains("no ID token for a code");
        let ours: Vec<_> = line.lines().filter(of_ours).collect();
        assert_eq!(ours.len(), 1, "{line}");
        assert!(ours[0].contains(why), "{line}");
        assert!(ours[0].contains(&provider.key_source.provider.to_string()));
        for text in [line, error.to_string(), format!("{error:?}")] {
            let text = text.to_lowercase();
            for never in ["canary", "s3cret", "the+code", "the%2bcode", "verifier"] {
                assert!(!text.contains(never), "{never}: {text}");
            }
        }
    }
}
