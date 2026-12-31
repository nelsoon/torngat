//! The platform's support in a customer's organization: what an administrator's key has there by the role
//! binding that an approval makes, on every side of the gate, and never more.

use super::approvals::{ON_WEB, Timed};
use super::*;
use crate::load::tests::tokens::judged::passes;

const DB: &str = "/v1/orgs/acme/projects/db/networks";

/// What the key is answered to `method uri body`, with nothing beside it.
pub(super) async fn by_key(s: &SignedIn, (method, uri): (&str, &str), body: Value) -> (u16, Value) {
    let (status, _, v) = s.send_by_key(keyed(method, uri, body)).await;
    (status.as_u16(), v)
}

/// A request without a token.
fn keyed(method: &str, uri: &str, body: Value) -> Request<Body> {
    let mut req = request(method, uri, "", body);
    req.headers_mut().remove(header::AUTHORIZATION);
    req
}

pub(super) async fn reads(s: &SignedIn, uri: &str) -> (u16, Value) {
    by_key(s, ("GET", uri), json!(null)).await
}

/// The refusal of the key, the same whatever is there.
pub(super) async fn assert_refused(s: &SignedIn, asked: (&str, &str), body: Value) {
    let (status, v) = by_key(s, asked, body).await;
    assert_eq!(status, 403, "{asked:?}: {v}");
    assert_eq!(reason(&v), "ADMIN_KEY_REFUSED", "{asked:?}");
    let (_, none) = by_key(s, ("GET", "/v1/orgs/none/projects"), json!(null)).await;
    assert_eq!(v, none, "{asked:?}");
}

fn in_text(at: time::OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

pub(super) fn labels() -> Value {
    json!({"labels": {"at": Uuid::now_v7()}})
}

/// A change of the network by the key, for [`SignedIn::send`].
fn change() -> Request<Body> {
    let mut req = keyed("PATCH", NETWORK, labels());
    req.extensions_mut().insert(testing::admin());
    req
}

impl SignedIn {
    /// Stores the role binding of an approval of `role` on `on` for support, which ends in an hour: its key.
    async fn supported(&self, on: &Scope, role: &str) -> String {
        let of = uid(&self.e.store, on).await;
        let id = Uuid::now_v7();
        let mut record = grant(id, on, Some(of), role, "");
        let made = now().replace_nanosecond(0).unwrap();
        let end = in_text(made + time::Duration::HOUR);
        record["principal"] = json!({"kind": "platform_support"});
        record["create_time"] = json!(in_text(made));
        record["origin"] = json!("approval");
        record["request"] = json!(Uuid::now_v7());
        record["condition"] = json!({"title": "", "formula": {
            "env": "condition/1", "text": format!("request.time < timestamp('{end}')"), "tags": [],
        }});
        let key = format!("iam/{}/bindings/{id}", on.segments().join("/"));
        self.e.put(&key, record).await;
        key
    }
}

/// An administrator's key reads and changes in a customer's organization what the approved role allows, where
/// it was approved, until the approval ends. Everything else is refused as if nothing had been approved, and
/// who it is there is nobody: what asks no permission is refused it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_key_has_only_what_support_was_approved() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.done("POST", NEW_NETWORK, network()).await;
    testing::write_project(&s.e.store, "acme", "db").await;
    testing::write_project(&s.e.store, "beta", "web").await;
    assert_refused(s, ("GET", NETWORKS), json!(null)).await;

    let viewer = s.supported(&web(), "viewer").await;
    assert_eq!(reads(s, NETWORKS).await.0, 200);
    assert_refused(s, ("PATCH", NETWORK), labels()).await;
    let elsewhere = [
        DB,
        "/v1/orgs/acme/projects/none/networks",
        "/v1/orgs/beta/projects/web/networks",
        "/v1/orgs/acme/projects",
        "/v1/orgs/system/projects",
        // They ask who belongs there, or whom a record names.
        WHOAMI,
        ALL,
        CURRENT,
        "/v1/orgs/acme/roles",
    ];
    for uri in elsewhere {
        assert_refused(s, ("GET", uri), json!(null)).await;
    }
    assert_refused(s, ("POST", ALL), json!({})).await;

    let editor = s.supported(&web(), "editor").await;
    assert_eq!(by_key(s, ("PATCH", NETWORK), labels()).await.0, 200);
    let given = json!({"spec": {"role": "viewer", "principal": named("user", "ann")}});
    assert_refused(s, ("POST", ON_WEB), given).await;
    // Nobody else has it.
    assert_eq!(s.networks("ann").await, 403);

    // On the organization: in each of its projects, and in no other organization.
    s.e.delete(&viewer).await;
    s.e.delete(&editor).await;
    assert_refused(s, ("GET", NETWORKS), json!(null)).await;
    s.supported(&org(), "viewer").await;
    for uri in [NETWORKS, DB, "/v1/orgs/acme/projects"] {
        assert_eq!(reads(s, uri).await.0, 200, "{uri}");
    }
    assert_refused(
        s,
        ("GET", "/v1/orgs/beta/projects/web/networks"),
        json!(null),
    )
    .await;

    // At its end.
    t.later.store(3000, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(reads(s, NETWORKS).await.0, 200);
    t.later.store(3601, std::sync::atomic::Ordering::SeqCst);
    for uri in [NETWORKS, DB, "/v1/orgs/acme/projects"] {
        assert_refused(s, ("GET", uri), json!(null)).await;
    }
    t.s.end().await;
}

/// Nothing that an administrator of the organization can break keeps support out, nor lets it in: a deny
/// rule for everybody, one that cannot be read, and a provider that cannot. A record for support that no
/// approval makes gives nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn support_needs_the_role_binding_alone() {
    let t = Timed::new().await;
    let s = &t.s;
    let key = s.supported(&web(), "viewer").await;
    s.e.put_raw(&rule_key("r"), b"cut off".to_vec()).await;
    s.e.put_raw(IDP_KEY, b"cut off".to_vec()).await;
    assert_eq!(reads(s, NETWORKS).await.0, 200);

    let stored: Value = serde_json::from_slice(&s.e.raw(&key).await.value).unwrap();
    for change in [
        |b: &mut Value| b["role"] = json!("admin"),
        |b: &mut Value| b["condition"]["formula"]["text"] = json!("true"),
        |b: &mut Value| {
            let b = b.as_object_mut().unwrap();
            b.remove("request");
            b.remove("condition");
            b.insert("origin".into(), json!("direct"));
        },
    ] {
        let mut record = stored.clone();
        change(&mut record);
        s.e.put(&key, record).await;
        assert_refused(s, ("GET", NETWORKS), json!(null)).await;
    }
    s.e.put(&key, stored).await;
    assert_eq!(reads(s, NETWORKS).await.0, 200);
    t.s.end().await;
}

/// A suspension holds support as everybody: it reads and changes nothing until the suspension ends. What it was not
/// approved is refused as before, and says nothing of the suspension.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_holds_the_key_of_support() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.done("POST", NEW_NETWORK, network()).await;
    s.supported(&web(), "editor").await;
    let suspension = s.e.suspension_to(&org(), "changes").await;
    assert_eq!(reads(s, NETWORKS).await.0, 200);
    let (status, v) = by_key(s, ("PATCH", NETWORK), labels()).await;
    assert_eq!(status, 403);
    assert_ne!(reason(&v), "ADMIN_KEY_REFUSED", "{v}");
    assert_refused(s, ("GET", "/v1/orgs/acme/projects"), json!(null)).await;
    s.e.resume(&suspension).await;
    assert_eq!(by_key(s, ("PATCH", NETWORK), labels()).await.0, 200);
    t.s.end().await;
}

/// The end of the access while a request of support is under way refuses the write: the role binding
/// removed, or the key taken off the administrators' list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_of_an_access_holds_a_write_of_support_that_is_under_way() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.done("POST", NEW_NETWORK, network()).await;
    let key = s.supported(&web(), "editor").await;
    let (status, v) = s.write(change(), NETWORK_KEY, async || {}).await;
    assert_eq!(status, 200, "{v}");
    let before = s.e.raw(NETWORK_KEY).await.value;
    let (status, v) = s
        .write(change(), NETWORK_KEY, async || {
            s.e.revoke(&web(), &key).await
        })
        .await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(s.e.raw(NETWORK_KEY).await.value, before);

    s.supported(&web(), "editor").await;
    let other = torngat_pki::admin::AdminFingerprint([9; 32]);
    let other = crate::admin_keys::AdminKeys::one(Name::new("other").unwrap(), other);
    let removed = async || testing::write_keys(&s.e.store, &other).await;
    let (status, v) = s.write(change(), NETWORK_KEY, removed).await;
    assert_eq!(status, 401, "{v}");
    assert_eq!(s.e.raw(NETWORK_KEY).await.value, before);
    t.s.end().await;
}

/// The access that ends by its time while the body of a request is on its way refuses the write, though
/// nothing that the write is conditioned on changed.
#[tokio::test]
async fn an_access_that_ends_while_a_body_is_read_writes_nothing() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.done("POST", NEW_NETWORK, network()).await;
    s.supported(&web(), "editor").await;
    for (later, want) in [(0, 200), (3601, 403)] {
        let before = s.e.raw(NETWORK_KEY).await.value;
        let (begun, go) = (Semaphore::new(0), Semaphore::new(0));
        let (begun, go) = (Arc::new(begun), Arc::new(go));
        let (begins, waits) = (begun.clone(), go.clone());
        let req = change().map(|body| {
            Body::from_stream(futures_util::stream::once(async move {
                begins.add_permits(1);
                waits.acquire().await.unwrap().forget();
                axum::body::to_bytes(body, usize::MAX).await
            }))
        });
        let mut sent = std::pin::pin!(s.send(req));
        tokio::select! {
            (status, _, v) = &mut sent => panic!("answered before its body: {status} {v}"),
            begun = begun.acquire() => begun.unwrap().forget(),
        }
        t.later.store(later, std::sync::atomic::Ordering::SeqCst);
        passes().await;
        go.add_permits(1);
        let (status, _, v) = sent.await;
        assert_eq!(status, want, "{v}");
        assert_eq!(s.e.raw(NETWORK_KEY).await.value != before, want == 200);
        if want != 200 {
            assert_eq!(reason(&v), "ADMIN_KEY_REFUSED");
        }
    }
    t.s.end().await;
}
