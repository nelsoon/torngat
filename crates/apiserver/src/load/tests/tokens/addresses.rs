//! The addresses that a service account's keys work from (`usable_from`, #558).

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use torngat_api::iam::ACCOUNT_DISABLED;

use super::account::by;
use super::*;
use crate::auth::{MAX_REFUSALS, Peer};
use crate::load::tests::accounts::{ALL, acme_s, is_disabled, key};
use crate::load::tests::grants::WEB;

const APP: &str = "/v1/orgs/acme/serviceAccounts/app";
const INSIDE: &str = "203.0.113.7:4000";
const EXTERNAL: &str = "198.51.100.7:4000";
const RANGE: &str = "203.0.113.0/24";

fn from(ranges: &[&str]) -> Value {
    json!({"usable_from": {"addresses": ranges}})
}

/// `req`, on a connection from `peer`.
pub(super) fn at_address(peer: &str, mut req: Request<Body>) -> Request<Body> {
    let peer: SocketAddr = peer.parse().unwrap();
    req.extensions_mut().insert(Peer::of(peer.ip()));
    req
}

impl Env {
    /// The administrator's change of `app` to `spec`, with the etag as it is now.
    async fn change_app(&self, spec: Value) -> Value {
        let etag = self.done("GET", APP, json!({})).await["metadata"]["etag"].clone();
        let body = json!({"etag": etag, "spec": spec});
        self.done("PATCH", APP, body).await
    }
}

impl SignedIn {
    /// With `app`, whose key works from [`RANGE`] alone, and which may read and write in `web`.
    async fn with_ranged_app() -> Self {
        let s = Self::with_app().await;
        s.e.done("POST", WEB, acme_s("editor", "app")).await;
        s.e.change_app(from(&[RANGE])).await;
        s
    }

    /// The answer to `method uri` with the key number `n`, from `peer`, by the listener's own code.
    async fn at(&self, peer: &str, n: u8, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let req = at_address(peer, by(n, method, uri, body));
        let (status, _, v) = self.send(req).await;
        (status.as_u16(), v)
    }

    async fn whoami_at(&self, peer: &str) -> (u16, Value) {
        self.at(peer, 1, "GET", WHOAMI, json!(null)).await
    }

    /// What `GET whoami` with the key number 1 and with `headers` is answered over a connection from
    /// `peer` that the listener took.
    async fn connected(&self, peer: &str, headers: &str) -> (u16, Value) {
        let conns = crate::Connections::new(self.app.clone(), 1, Listener::Network);
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let proved = testing::proved(Some(torngat_pki::admin::AdminFingerprint([1; 32])));
        conns.serve(server, peer.parse().unwrap(), proved);
        let head =
            format!("GET {WHOAMI} HTTP/1.1\r\nhost: api\r\n{headers}connection: close\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut told = String::new();
        client.read_to_string(&mut told).await.unwrap();
        let (head, body) = told.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(body).unwrap())
    }

    /// What a key that nobody recorded is told.
    async fn nobody(&self) -> (u16, Value) {
        let told = self.at(INSIDE, 9, "GET", WHOAMI, json!(null)).await;
        assert_eq!(told.0, 401);
        told
    }
}

/// S-R27: outside its ranges a good key is refused as one that nobody has, word for word, and costs
/// its address what such a key does. In them it works, and `whoami` has the address that is compared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_from_another_address_is_refused_like_an_unknown_key() {
    let s = SignedIn::with_ranged_app().await;
    let nobody = s.nobody().await;
    assert_eq!(s.whoami_at(EXTERNAL).await, nobody);
    // An address that is not known is in no range.
    let (status, _, v) = s.send(by(1, "GET", WHOAMI, json!(null))).await;
    assert_eq!((status.as_u16(), v), nobody);
    let (status, v) = s.whoami_at(INSIDE).await;
    assert_eq!((status, &v["source"]), (200, &json!("203.0.113.7")), "{v}");
    assert_eq!(s.at(INSIDE, 1, "GET", NETWORKS, json!(null)).await.0, 200);

    // As `an_unknown_account_key_costs_its_address_a_refusal`: once, however often it comes.
    let limited = an_address();
    let ask = async |n: u8, peer: &str| {
        let mut req = at_address(peer, by(n, "GET", WHOAMI, json!(null)));
        req.extensions_mut().insert(limited.clone());
        s.send(req).await.0.as_u16()
    };
    for _ in 0..2 * MAX_REFUSALS {
        assert_eq!(ask(1, EXTERNAL).await, 401);
    }
    for n in 2..=10 {
        assert_eq!(ask(n, EXTERNAL).await, 401);
    }
    assert_eq!(ask(1, EXTERNAL).await, 429);
    s.end().await;
}

/// S-R27: the address is the connection's. What a caller writes in its request moves it nowhere, not
/// into a range nor out of it. An IPv4 caller of a socket for both kinds is known by its IPv4 address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_header_moves_an_account_s_address() {
    let s = SignedIn::with_ranged_app().await;
    for name in [
        "x-forwarded-for",
        "x-real-ip",
        "forwarded",
        "true-client-ip",
        "cf-connecting-ip",
        "x-client-ip",
        "x-envoy-external-address",
    ] {
        let says = |address: &str| match name {
            "forwarded" => format!("{name}: for={address}\r\n"),
            _ => format!("{name}: {address}\r\n"),
        };
        let (status, v) = s.connected(EXTERNAL, &says("203.0.113.7")).await;
        assert_eq!((status, reason(&v)), (401, &json!(null)), "{name}: {v}");
        let (status, v) = s.connected(INSIDE, &says("198.51.100.7")).await;
        assert_eq!(
            (status, &v["source"]),
            (200, &json!("203.0.113.7")),
            "{name}"
        );
    }
    let (status, v) = s.connected("[::ffff:203.0.113.7]:4000", "").await;
    assert_eq!((status, &v["source"]), (200, &json!("203.0.113.7")));
    assert_eq!(s.connected("[::ffff:198.51.100.7]:4000", "").await.0, 401);
    assert_eq!(s.connected("[2001:db8:12::7]:4000", "").await.0, 401);
    s.e.change_app(from(&["2001:db8:12::/48"])).await;
    let (status, v) = s.connected("[2001:db8:12::7]:4000", "").await;
    assert_eq!((status, &v["source"]), (200, &json!("2001:db8:12::7")));
    assert_eq!(s.connected(INSIDE, "").await.0, 401);
    // Without ranges, from everywhere.
    s.e.change_app(json!({"usable_from": null})).await;
    for peer in [INSIDE, EXTERNAL, "[2001:db8:13::7]:4000"] {
        assert_eq!(s.connected(peer, "").await.0, 200, "{peer}");
    }
    s.end().await;
}

/// S-R27: that a key is over, or its account disabled, is told only where it works: elsewhere it would
/// say that somebody has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reason_is_told_only_at_an_allowed_address() {
    let s = SignedIn::with_ranged_app().await;
    let nobody = s.nobody().await;
    s.e.done("PATCH", APP, is_disabled(true)).await;
    let (status, v) = s.whoami_at(INSIDE).await;
    assert_eq!((status, reason(&v)), (401, &json!(ACCOUNT_DISABLED)));
    assert_eq!(s.whoami_at(EXTERNAL).await, nobody);
    s.e.change_app(json!({"disabled": false})).await;
    s.key_ends(1, now()).await;
    let (status, v) = s.whoami_at(INSIDE).await;
    assert_eq!((status, reason(&v)), (401, &json!("KEY_EXPIRED")));
    assert_eq!(s.whoami_at(EXTERNAL).await, nobody);
    s.end().await;
}

/// S-R27: ranges set while a write is under way refuse it, though its caller was let in before. Those
/// that it is in let it through: the caller is checked again, not turned away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ranges_set_while_a_write_is_in_flight_refuse_it() {
    let s = SignedIn::with_app().await;
    s.e.done("POST", WEB, acme_s("editor", "app")).await;
    let made = s.at(INSIDE, 1, "POST", NEW_NETWORK, network()).await;
    assert_eq!(made.0, 200);
    let stored = async || s.e.store.get(&at(NETWORK_KEY)).await.unwrap();
    for (range, want) in [("198.51.100.0/24", 401), (RANGE, 200)] {
        s.e.change_app(json!({"usable_from": null})).await;
        let was = stored().await;
        let body = json!({"labels": {"at": Uuid::now_v7()}});
        let req = at_address(INSIDE, by(1, "PATCH", NETWORK, body));
        let meanwhile = async || drop(s.e.change_app(from(&[range])).await);
        let (status, v) = s.write(req, NETWORK_KEY, meanwhile).await;
        // One that is let in still may be told to come again: its key's record moved.
        assert_eq!(status, want, "{range}: {v}");
        assert_eq!(stored().await == was, want == 401, "{range}");
    }
    s.end().await;
}

/// S-R28: the role that makes keys does not say where they work: who holds it cannot use the key that
/// they made but from an address of the account's. Nor does an account with `admin` move its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewer_cannot_use_the_key_it_made() {
    let s = SignedIn::with_ranged_app().await;
    let role = torngat_api::iam::ACCOUNT_KEY_ROLE;
    s.e.grant(&org(), role, "kim").await;
    let kim = s.signed("kim").await;
    let ask = async |method: &str, uri: &str, body: Value| {
        let (status, _, v) = s.send(request(method, uri, &kim, body)).await;
        (status.as_u16(), v)
    };
    let (status, v) = ask("POST", &format!("{APP}/keys"), key("next", 2)).await;
    assert_eq!(status, 200, "{v}");
    let whoami = async |peer: &str| s.at(peer, 2, "GET", WHOAMI, json!(null)).await;
    assert_eq!(whoami(EXTERNAL).await, s.nobody().await);
    assert_eq!(whoami(INSIDE).await.0, 200);

    let etag = ask("GET", APP, json!(null)).await.1["metadata"]["etag"].clone();
    for spec in [json!({"usable_from": null}), from(&["198.51.100.0/24"])] {
        let (status, v) = ask("PATCH", APP, json!({"etag": etag, "spec": spec})).await;
        let lacks = &v["error"]["details"][0]["permission"];
        assert_eq!((status, lacks), (403, &json!("iam.serviceAccounts.update")));
    }
    assert_eq!(
        s.e.done("GET", APP, json!({})).await["spec"]["usable_from"],
        from(&[RANGE])["usable_from"]
    );
    s.end().await;
}

/// S-R28: an account with `admin` changes where another's keys work, and never where its own do, with
/// the etag and all: a key that was taken would free itself. It may still stop itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_cannot_change_its_own_usable_from() {
    let s = SignedIn::with_ranged_app().await;
    s.e.done("POST", ACME, acme_s("admin", "app")).await;
    s.e.new_account("other").await;
    let change = async |account: &str, spec: Value| {
        let uri = format!("{ALL}/{account}");
        let (_, read) = s.at(INSIDE, 1, "GET", &uri, json!(null)).await;
        let body = json!({"etag": read["metadata"]["etag"], "spec": spec});
        s.at(INSIDE, 1, "PATCH", &uri, body).await
    };
    for spec in [
        json!({"usable_from": null}),
        from(&[RANGE, "198.51.100.0/24"]),
        json!({"usable_from": null, "disabled": true}),
    ] {
        let (status, v) = change("app", spec.clone()).await;
        assert_eq!(
            (status, &v["error"]["status"]),
            (400, &json!("FAILED_PRECONDITION")),
            "{spec}: {v}"
        );
        let said = v["error"]["message"].as_str().unwrap();
        assert!(said.contains("cannot change its own usable_from"), "{said}");
    }
    assert_eq!(s.whoami_at(EXTERNAL).await.0, 401);
    // Sent back as it is, it changes nothing of it.
    assert_eq!(change("app", from(&[RANGE])).await.0, 200);
    let (status, v) = change("other", from(&[RANGE])).await;
    assert_eq!(
        (status, &v["spec"]["usable_from"]),
        (200, &from(&[RANGE])["usable_from"])
    );
    assert_eq!(change("app", json!({"disabled": true})).await.0, 200);
    s.end().await;
}

/// A range that has none of a program's addresses shuts out that account, and nobody else: another
/// account goes on, and so do people and administrators, who set it right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_range_shuts_out_only_the_account() {
    let s = SignedIn::with_app().await;
    s.e.new_account("other").await;
    s.e.new_key("other", "ci", 2).await;
    s.e.grant(&org(), "admin", "ann").await;
    let ann = s.signed("ann").await;
    s.e.change_app(from(&["192.0.2.0/24"])).await;
    assert_eq!(s.whoami_at(INSIDE).await.0, 401);
    assert_eq!(s.at(INSIDE, 2, "GET", WHOAMI, json!(null)).await.0, 200);
    let of_ann = |method: &str, body: Value| at_address(INSIDE, request(method, APP, &ann, body));
    let (status, _, read) = s.send(of_ann("GET", json!(null))).await;
    assert_eq!(status, 200, "{read}");
    let right = json!({"etag": read["metadata"]["etag"], "spec": from(&[RANGE])});
    assert_eq!(s.send(of_ann("PATCH", right)).await.0, 200);
    assert_eq!(s.whoami_at(INSIDE).await.0, 200);
    s.end().await;
}
