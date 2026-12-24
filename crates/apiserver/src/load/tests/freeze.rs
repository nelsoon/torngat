//! What the operator froze (#552) as the gate decides on it: who is refused what, what they are
//! told, and what a request decided before the freeze still writes.

use super::proof::{Asked, CORP_KEY, INSTANCE, NETWORK, UPLOAD_KEY, in_project, labels};
use super::*;

const FREEZES: &str = "/v1/platform/freezes";
const PART: &str = "/v1/orgs/acme/projects/web/images/up/upload/parts/2";
const UPLOAD: &str = "/v1/orgs/acme/projects/web/images/up/upload";
const CORP: &str = "/v1/orgs/acme/identityProviders/corp";

impl Env {
    /// Freezes `on` as the operator does: the freeze's id.
    async fn freeze(&self, on: &Scope) -> String {
        let names = on.segments();
        let mut body = json!({
            "organization": names[1], "level": "stopped", "reason": "unpaid", "note": "ticket 4711",
        });
        if let Some(project) = names.get(3) {
            body["project"] = json!(project);
        }
        let key = Roles::default();
        let (status, _, made) = self.call(key, "POST", FREEZES, body).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        let made: Value = serde_json::from_str(&made).unwrap();
        made["uid"].as_str().unwrap().to_owned()
    }

    async fn lift(&self, freeze: &str) {
        let uri = format!("{FREEZES}/{freeze}:lift");
        let why = json!({"reason": "paid"});
        let (status, _, body) = self.call(Roles::default(), "POST", &uri, why).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn everything(&self) -> Vec<(Key, torngat_store::Versioned)> {
        self.store.export().await.unwrap()
    }
}

/// F8: a create, a change or a delete that was let in, then the freeze of its project or its
/// organization, then its write: it is refused, writes nothing, and says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_racing_a_freeze_is_refused() {
    for on in [web(), org()] {
        for asked in in_project() {
            let what = format!("{} {} on {on:?}", asked.0, asked.1);
            let e = Env::filled().await;
            e.grant(&on, "editor", "eddy").await;
            let before = e.values().await;
            let freeze = async || drop(e.freeze(&on).await);
            let (status, body) = e.call_then(e.user("eddy"), asked, freeze).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
            assert!(body.contains("FROZEN"), "{what}: {body}");
            assert_eq!(e.values().await, before, "{what}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// F10, F11: whoever may change something in what is frozen, the administrator's key too, is refused
/// and told by which freeze and why, never who made it nor the operator's note. Everything can
/// still be read. After the lift it goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_customer_reads_and_is_told_why() {
    for on in [web(), org()] {
        let e = Env::filled().await;
        e.grant(&org(), "admin", "ann").await;
        let freeze = e.freeze(&on).await;
        let before = e.everything().await;
        let resource = crate::tenancy::path(&on);
        for (method, uri, body, _) in in_project() {
            let by_ann = e.call(e.user("ann"), method, uri, body.clone()).await;
            let by_key = e.call(Roles::default(), method, uri, body).await;
            assert_eq!(by_ann.0, StatusCode::FORBIDDEN, "{uri}: {}", by_ann.2);
            assert_eq!((by_ann.0, &by_ann.2), (by_key.0, &by_key.2), "{uri}");
            let told: Value = serde_json::from_str(&by_ann.2).unwrap();
            let message = format!("{resource} is frozen by the platform's operator: unpaid");
            assert_eq!(
                told["error"],
                json!({
                    "code": 403, "status": "PERMISSION_DENIED", "message": message,
                    "details": [{
                        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                        "reason": "FROZEN",
                        "domain": "api.torngat",
                        "metadata": {
                            "resource": resource, "freeze": freeze, "level": "stopped",
                            "freeze_reason": "unpaid",
                        },
                    }],
                })
            );
        }
        assert_eq!(e.everything().await, before, "{resource}");
        for uri in [
            "/v1/orgs/acme",
            "/v1/orgs/acme/freezes",
            "/v1/orgs/acme/projects/web",
            PROVIDERS,
            NETWORKS,
            NETWORK,
            INSTANCE,
        ] {
            let status = e.status(e.user("ann"), "GET", uri).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
        }
        // Let in: the instance runs nowhere, which is all that is in the way.
        for stream in ["console", "consoleOutput"] {
            let uri = format!("{INSTANCE}/{stream}");
            let (status, _, body) = e.call(e.user("ann"), "GET", &uri, json!({})).await;
            assert_ne!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
            assert!(!body.contains("FROZEN"), "{uri}: {body}");
        }
        e.lift(&freeze).await;
        let (status, _, body) = e.call(e.user("ann"), "PATCH", NETWORK, labels()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        e.store.shutdown().await.unwrap();
    }
}

/// Whoever may not change it anyway is not told that it is frozen: a reader, someone with no role,
/// someone of another organization get the answer they got before, byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_freeze_is_not_told_to_whom_it_does_not_stop() {
    let e = Env::filled().await;
    e.grant(&org(), "viewer", "vera").await;
    e.grant(&org(), "admin", "ann").await;
    let strangers = As::of(Uuid::now_v7(), "ann");
    let ask = async || {
        let mut told = Vec::new();
        for who in [e.user("vera"), e.user("nobody"), strangers.clone()] {
            for (method, uri, body, _) in in_project() {
                let (status, _, body) = e.call(who.clone(), method, uri, body).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{who:?} {uri}: {body}");
                told.push(body);
            }
        }
        told
    };
    let before = ask().await;
    e.freeze(&org()).await;
    e.freeze(&web()).await;
    assert_eq!(ask().await, before);
    e.store.shutdown().await.unwrap();
}

/// F17: a freeze whose record cannot be read refuses the same, without a reason to tell, and the
/// operator lifts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_freeze_refuses() {
    for (key, on) in [
        ("holds/orgs/acme", org()),
        ("holds/orgs/acme/projects/web", web()),
    ] {
        let e = Env::filled().await;
        e.put(key, json!({"v": 2})).await;
        let ask = async || {
            let key = Roles::default();
            let (status, _, body) = e.call(key, "PATCH", NETWORK, labels()).await;
            (status, serde_json::from_str::<Value>(&body).unwrap())
        };
        let (status, told) = ask().await;
        let resource = crate::tenancy::path(&on);
        assert_eq!(status, StatusCode::FORBIDDEN, "{told}");
        let about = &told["error"]["details"][0]["metadata"];
        assert_eq!(*about, json!({"resource": resource}));
        let mut of = json!({"organization": "acme", "reason": "damaged"});
        if on != org() {
            of["project"] = json!("web");
        }
        let lift = format!("{FREEZES}:lift");
        let (status, _, body) = e.call(Roles::default(), "POST", &lift, of).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(ask().await.0, StatusCode::OK);
        e.store.shutdown().await.unwrap();
    }
}

/// An administrator of a frozen organization can stop an identity provider, which only takes access
/// away, and nothing else of it: not start it, change it, delete it or make another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_customer_can_still_stop_a_provider() {
    let e = Env::new().await;
    let mut corp = provider(&org(), Uuid::from_u128(9));
    corp["metadata"]["name"] = json!("corp");
    e.put(CORP_KEY, corp).await;
    e.grant(&org(), "admin", "ann").await;
    // Let in before the freeze and written after it: decided again, and it still goes through.
    let stop: Asked = (
        "POST",
        "/v1/orgs/acme/identityProviders/corp:disable",
        json!({}),
        CORP_KEY,
    );
    let freeze = async || drop(e.freeze(&org()).await);
    let (status, body) = e.call_then(e.user("ann"), stop.clone(), freeze).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let disabled = async || {
        let read = e.store.get(&at(CORP_KEY)).await.unwrap().unwrap();
        let etag = crate::revision::etag(e.st.cluster, read.revision);
        let read: Value = serde_json::from_slice(&read.value).unwrap();
        (read["spec"]["disabled"].clone(), etag)
    };
    let (stopped, etag) = disabled().await;
    assert_eq!(stopped, true);
    let (status, _, body) = e.call(e.user("ann"), stop.0, stop.1, stop.2).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let before = e.everything().await;
    let start = format!("{CORP}:enable");
    // Its last suffix names the method, here and in the handler.
    let both = format!("{CORP}:disable:enable");
    for (method, uri, body) in [
        ("POST", start.as_str(), json!({"etag": etag})),
        ("POST", both.as_str(), json!({"etag": etag})),
        ("PATCH", CORP, json!({"etag": etag, "labels": {"a": "b"}})),
        ("DELETE", CORP, json!({})),
        ("POST", NEW_PROVIDER, json!({"spec": {}})),
    ] {
        let (status, _, body) = e.call(e.user("ann"), method, uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
        assert!(body.contains("FROZEN"), "{method} {uri}: {body}");
    }
    assert_eq!(e.everything().await, before);
    e.store.shutdown().await.unwrap();
}

/// No role is given or taken away on what is frozen, itself or by its organization's freeze, also by
/// a request that was let in before; the administrator's key is refused the same, and who has which
/// role is still read. After the lift it goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_customer_gives_and_takes_no_role() {
    const ON_ORG: &str = "/v1/orgs/acme/roleBindings";
    const ON_WEB: &str = "/v1/orgs/acme/projects/web/roleBindings";
    for (frozen, on, all) in [
        (org(), org(), ON_ORG),
        (org(), web(), ON_WEB),
        (web(), web(), ON_WEB),
    ] {
        let e = Env::new().await;
        e.grant(&org(), "admin", "ann").await;
        let vera_s = e.grant(&on, "viewer", "vera").await;
        let one = format!("{all}/{}", vera_s.rsplit('/').next().unwrap());
        let new = json!({"spec": {
            "role": "viewer",
            "principal": {"kind": "user", "provider": "idp", "id": "bob"},
        }});
        let bindings = given_on(&on, "bindings").unwrap();
        let given = async || e.store.list(&bindings, None, 100).await.unwrap();
        let before = given().await;
        for (method, uri, body) in [
            ("POST", all, new.clone()),
            ("DELETE", one.as_str(), json!({})),
        ] {
            let what = format!("{method} on {on:?}, frozen: {frozen:?}");
            let (reached, go) = e.store.pause_next_get(state_key(&on).unwrap());
            let freeze = async {
                reached.await.unwrap();
                let freeze = e.freeze(&frozen).await;
                drop(go);
                freeze
            };
            let let_in = e.call(e.user("ann"), method, uri, body.clone());
            let both = async { tokio::join!(let_in, freeze) };
            let both = tokio::time::timeout(Duration::from_secs(60), both).await;
            let ((status, _, told), freeze) = both.unwrap();
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {told}");
            assert!(told.contains("FROZEN"), "{what}: {told}");
            for later in [
                e.call(e.user("ann"), method, uri, body.clone()).await,
                e.call(Roles::default(), method, uri, body).await,
            ] {
                assert_eq!((later.0, later.2), (status, told.clone()), "{what}");
            }
            assert_eq!(given().await, before, "{what}");
            for uri in [all, one.as_str()] {
                let read = e.status(e.user("ann"), "GET", uri).await;
                assert_eq!(read, StatusCode::OK, "{uri}, {what}");
            }
            e.lift(&freeze).await;
        }
        let (status, _, body) = e.call(e.user("ann"), "DELETE", &one, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(given().await.len(), before.len() - 1);
        e.store.shutdown().await.unwrap();
    }
}

/// F25: an upload's parts and its finish are refused under a freeze; what was sent stays and can be
/// read, and the upload goes on after the lift.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_waits_out_a_freeze() {
    let e = Env::new().await;
    e.upload().await;
    e.grant(&web(), "editor", "eddy").await;
    let ask = async |method, uri: &str| {
        let (status, _, body) = e.call(e.user("eddy"), method, uri, json!({})).await;
        (status, body)
    };
    let sent = ask("GET", UPLOAD).await;
    assert_eq!(sent.0, StatusCode::OK, "{}", sent.1);
    let freeze = e.freeze(&org()).await;
    let image = e.value(UPLOAD_KEY).await;
    let finish = format!("{UPLOAD}:finish");
    for (method, uri) in [("PUT", PART), ("POST", finish.as_str())] {
        let (status, body) = ask(method, uri).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
        assert!(body.contains("FROZEN"), "{uri}: {body}");
    }
    assert_eq!(ask("GET", UPLOAD).await, sent);
    assert_eq!(e.value(UPLOAD_KEY).await, image);
    e.lift(&freeze).await;
    let (status, body) = ask("PUT", PART).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.store.shutdown().await.unwrap();
}

/// F15, and a freeze goes by the name: what is under one is not deleted, by its own freeze or by its
/// organization's, so no later project of the name comes under it, nor escapes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_thing_is_not_deleted() {
    for on in [web(), org()] {
        let e = Env::new().await;
        e.grant(&org(), "admin", "ann").await;
        let of = uid(&e.store, &web()).await;
        let uri = format!("/v1/orgs/acme/projects/web?uid={of}");
        let freeze = e.freeze(&on).await;
        let before = e.everything().await;
        let (status, _, body) = e.call(e.user("ann"), "DELETE", &uri, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("FROZEN"), "{body}");
        assert_eq!(e.everything().await, before);
        e.lift(&freeze).await;
        let (status, _, body) = e.call(e.user("ann"), "DELETE", &uri, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        e.store.shutdown().await.unwrap();
    }
}

/// The platform's own organization (#553) is frozen as any other: the administrator's key, the only
/// way in, is refused its changes there, and still freezes and lifts, on the platform's routes. Its
/// delete is no freeze's to refuse: it never passes, frozen or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_platform_organization_is_frozen_as_any_other() {
    const SYSTEM: &str = "/v1/platform/organizations/system";
    const NEW: &str = "/v1/orgs/system/projects?project_id=tools";
    let e = Env::new().await;
    let made = crate::ensure_platform_organization(&e.store).await;
    assert_eq!(made.unwrap(), crate::PlatformOrganization::Made);
    let system = Scope::Organization {
        org: Name::new("system").unwrap(),
    };
    let new = json!({"spec": {}});
    let key = Roles::default;
    let (status, _, body) = e.call(key(), "POST", NEW, new.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let undeleted = async || {
        let (status, _, body) = e.call(key(), "DELETE", SYSTEM, json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let own = "orgs/system is the platform's own organization";
        assert!(body.contains(own), "{body}");
    };
    undeleted().await;

    let freeze = e.freeze(&system).await;
    let before = e.everything().await;
    for (method, uri, body) in [
        ("POST", "/v1/orgs/system/projects?project_id=more", new),
        ("PATCH", "/v1/orgs/system", labels()),
        (
            "POST",
            "/v1/orgs/system/projects/tools/networks?network_id=n1",
            network(),
        ),
        (
            "DELETE",
            "/v1/orgs/system/projects/tools/networks/n1",
            json!({}),
        ),
    ] {
        let (status, _, told) = e.call(key(), method, uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {told}");
        assert!(told.contains("FROZEN"), "{uri}: {told}");
    }
    undeleted().await;
    assert_eq!(e.everything().await, before);
    let status = e
        .status(key(), "GET", "/v1/orgs/system/projects/tools")
        .await;
    assert_eq!(status, StatusCode::OK);

    e.lift(&freeze).await;
    let (status, _, body) = e.call(key(), "PATCH", "/v1/orgs/system", labels()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.store.shutdown().await.unwrap();
}
