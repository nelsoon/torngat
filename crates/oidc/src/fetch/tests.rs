#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use uuid::Uuid;

use super::*;
use crate::testing::{Answer, DISCOVERY, Double, ISSUER, KEYS};

const SOURCE: KeySource = KeySource::new(Uuid::from_u128(1), 1);

fn target(double: &Double) -> Target {
    Target {
        source: SOURCE,
        issuer: ISSUER.into(),
        ca: Some(double.ca().into()),
    }
}

async fn fetch(fetcher: &Fetcher, target: &Target) -> Result<Fetched, FetchError> {
    let given = fetcher.fetch(target, None, &Arc::new(())).await;
    given.map_err(|failed| failed.error)
}

fn raw(head: &str, body: &str) -> Answer {
    Answer::Raw(format!("HTTP/1.1 {head}\r\n\r\n{body}").into_bytes())
}

/// The discovery document with `jwks_uri` at `address`.
fn keys_at(address: &str) -> Answer {
    Answer::ok(format!(
        r#"{{"issuer": "{ISSUER}", "jwks_uri": "{address}"}}"#
    ))
}

#[tokio::test]
async fn a_fetch_takes_the_keys_and_sends_nothing_of_ours() {
    let double = Double::start().await;
    let fetcher = Fetcher::new(Reach::Loopback, double.names());
    let steps = (fetcher.step.as_secs(), fetcher.total.as_secs());
    assert_eq!(steps, (5, 10));
    let fetched = fetch(&fetcher, &target(&double)).await.unwrap();
    assert_eq!(fetched.keys.len(), 1);
    let request = |path: &str, host: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nhost: {host}\r\nuser-agent: torngat\r\n\
             accept-encoding: identity\r\n\r\n"
        )
    };
    let both = [request(DISCOVERY, "idp.test"), request(KEYS, "keys.test")];
    assert_eq!(double.requests(), both);
    // The key set alone, once its address is known.
    let known = Some(fetched.jwks_uri);
    let again = fetcher.fetch(&target(&double), known, &Arc::new(())).await;
    assert_eq!(again.unwrap().keys.len(), 1);
    assert_eq!(double.requests(), both[1..]);
}

#[tokio::test]
async fn the_key_fetch_is_bounded_and_follows_no_redirect() {
    let double = Double::start().await;
    let mut fetcher = Fetcher::new(Reach::Loopback, double.names());
    let target = target(&double);
    let chunked = |document: &str, to: usize| {
        let body = document.to_owned() + &" ".repeat(to - document.len());
        let body = format!("{to:x}\r\n{body}\r\n0\r\n\r\n");
        raw("200 OK\r\nTransfer-Encoding: chunked", &body)
    };
    let padded = |document: &str, to: usize| {
        Answer::ok(document.to_owned() + &" ".repeat(to - document.len()))
    };
    let document = format!(r#"{{"issuer": "{ISSUER}", "jwks_uri": "https://keys.test{KEYS}"}}"#);
    let set = r#"{"keys": []}"#;
    // As long as may be.
    double.answer(DISCOVERY, Some(padded(&document, MAX_DOCUMENT_BYTES)));
    double.answer(KEYS, Some(padded(set, MAX_KEY_SET_BYTES)));
    assert!(fetch(&fetcher, &target).await.unwrap().keys.is_empty());
    double.requests();
    for (path, document, longest) in [
        (DISCOVERY, &document[..], MAX_DOCUMENT_BYTES),
        (KEYS, set, MAX_KEY_SET_BYTES),
    ] {
        let with = |head: &str| {
            let length = document.len();
            raw(&format!("{head}\r\nContent-Length: {length}"), document)
        };
        for answer in [
            padded(document, longest + 1),
            chunked(document, longest + 1),
            // Each with a good document, which alone would do.
            with("302 Found\r\nLocation: https://keys.test/keys"),
            with("500 Internal Server Error"),
            with("206 Partial Content"),
            with("200 OK\r\nContent-Encoding: gzip"),
            Answer::ok("not JSON"),
        ] {
            double.answer(path, Some(answer.clone()));
            let given = fetch(&fetcher, &target).await.map(drop);
            assert_eq!(given, Err(FetchError::NotADocument), "{path}");
            let asked = double.requests();
            assert_eq!(asked.len(), if path == DISCOVERY { 1 } else { 2 });
        }
        double.answer(path, None);
    }
    // No head; then a body that never ends.
    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{";
    for (stalled, step, total) in [(&b""[..], 100, 60_000), (&head[..], 60_000, 1_000)] {
        fetcher.step = Duration::from_millis(step);
        fetcher.total = Duration::from_millis(total);
        for path in [DISCOVERY, KEYS] {
            double.answer(path, Some(Answer::Stall(stalled.to_vec())));
            let given = timeout(Duration::from_secs(20), fetch(&fetcher, &target)).await;
            assert_eq!(given.unwrap().map(drop), Err(FetchError::Unreachable));
            double.answer(path, None);
        }
    }
}

#[tokio::test]
async fn a_discovery_document_must_be_its_issuer_s() {
    let double = Double::start().await;
    let fetcher = Fetcher::new(Reach::Loopback, double.names());
    let keys = format!("https://keys.test{KEYS}");
    for document in [
        format!(r#"{{"issuer": "{ISSUER}/", "jwks_uri": "{keys}"}}"#),
        format!(r#"{{"issuer": "https://IDP.test", "jwks_uri": "{keys}"}}"#),
        format!(r#"{{"jwks_uri": "{keys}"}}"#),
        format!(r#"{{"issuer": "{ISSUER}"}}"#),
        format!(r#"{{"issuer": "{ISSUER}", "jwks_uri": ["{keys}"]}}"#),
        format!(r#"{{"issuer": "{ISSUER}", "jwks_uri": "{keys}", "jwks_uri": "{keys}"}}"#),
    ] {
        double.answer(DISCOVERY, Some(Answer::ok(&document)));
        let given = fetch(&fetcher, &target(&double)).await.map(drop);
        assert_eq!(given, Err(FetchError::NotADocument), "{document}");
        assert_eq!(double.requests().len(), 1);
    }
}

/// The address of the key set is the provider's word: it is no freer than the issuer's own.
#[tokio::test]
async fn a_key_address_on_another_host_obeys_the_same_rules() {
    let double = Double::start().await;
    let fetcher = Fetcher::new(Reach::Loopback, double.names());
    for other in [
        "http://keys.test/keys",
        "https://keys.test:8443/keys",
        "https://keys.test:80/keys",
        "https://user:word@keys.test/keys",
        "https://keys.test/keys#x",
        "file:///etc/passwd",
        "/keys",
    ] {
        double.answer(DISCOVERY, Some(keys_at(other)));
        let given = fetch(&fetcher, &target(&double)).await.map(drop);
        assert_eq!(given, Err(FetchError::NotADocument), "{other}");
        assert_eq!(double.requests().len(), 1, "{other}");
    }
    // A name of another address than the issuer's, one that may not be reached.
    let here = double.address();
    let names = Names::Fake(Arc::new(move |host, _| {
        Ok(vec![match host {
            "idp.test" => here,
            _ => SocketAddr::from(([0, 0, 0, 0], here.port())),
        }])
    }));
    let fetcher = Fetcher::new(Reach::Loopback, names);
    double.answer(DISCOVERY, None);
    let given = fetch(&fetcher, &target(&double)).await.map(drop);
    assert_eq!(given, Err(FetchError::Unreachable));
    assert_eq!(double.requests().len(), 1);
}

#[test]
fn a_provider_is_fetched_on_port_443_only() {
    let at = |issuer: &str| discovery(issuer).map(|uri| uri.to_string());
    let document = format!("https://a.example{DISCOVERY}");
    assert_eq!(at("https://a.example").as_ref(), Some(&document));
    assert_eq!(at("https://a.example/").as_ref(), Some(&document));
    let tenant = format!("https://a.example:443/t/{DISCOVERY}");
    assert_eq!(at("https://a.example:443/t//"), Some(tenant));
    for refused in [
        "https://a.example:8443",
        "https://a.example:7443/t",
        "https://a.example:80",
        "https://a.example:0443",
        "https://a.example:65979",
        "https://a.example:",
        "https://[2606:4700::1111]:8443",
        "http://a.example",
        "https://u@a.example",
        "https://a.example?x",
        "https://a.example#x",
        "https://",
        "",
    ] {
        assert_eq!(at(refused), None, "{refused}");
    }
}

#[tokio::test]
async fn every_unreachable_provider_gets_one_text() {
    let double = Double::start().await;
    let good = || target(&double);
    let closed = SocketAddr::from(([127, 0, 0, 1], 1));
    let to = |address| Names::Fake(Arc::new(move |_, _| Ok(vec![address])));
    let unknown = Names::Fake(Arc::new(|_, _| Err(std::io::ErrorKind::NotFound.into())));
    let others = target(&Double::start().await);
    for (what, names, target) in [
        ("no address", unknown, good()),
        ("no connection", to(closed), good()),
        ("not allowed", to(([0, 0, 0, 0], 443).into()), good()),
        ("another authority", double.names(), others),
        (
            "the system's",
            double.names(),
            Target { ca: None, ..good() },
        ),
        (
            "no certificate",
            double.names(),
            Target {
                ca: Some("x".into()),
                ..good()
            },
        ),
        (
            "another port",
            double.names(),
            Target {
                issuer: format!("{ISSUER}:8443"),
                ..good()
            },
        ),
    ] {
        let mut fetcher = Fetcher::new(Reach::Loopback, names);
        // The system would trust the provider: a record's certificate stands in its place.
        if target.ca.is_some() {
            fetcher.system = trusting(double.ca());
        }
        let given = fetch(&fetcher, &target).await.map(drop).unwrap_err();
        assert_eq!(
            given.to_string(),
            "the provider cannot be reached",
            "{what}"
        );
    }
}
