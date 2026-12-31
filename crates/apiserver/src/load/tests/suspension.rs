//! What the operator suspended (#552) as the gate decides on it: who is refused what, what they are
//! told, and what a request decided before the suspension still writes.

use super::proof::{Asked, CORP_KEY, INSTANCE, NETWORK, UPLOAD_KEY, in_project, labels};
use super::*;
use torngat_api::tenancy::State as Life;
use torngat_seam::project_key::ProjectKeyRecord;

const SUSPENSIONS: &str = "/v1/platform/suspensions";
const PART: &str = "/v1/orgs/acme/projects/web/images/up/upload/parts/2";
const UPLOAD: &str = "/v1/orgs/acme/projects/web/images/up/upload";
const CORP: &str = "/v1/orgs/acme/identityProviders/corp";

/// How far a suspension goes.
pub(super) const LEVELS: [&str; 2] = ["changes", "stopped"];

impl Env {
    /// Suspends `on` as the operator does: the suspension's id.
    async fn suspension(&self, on: &Scope) -> String {
        self.suspension_to(on, "stopped").await
    }

    /// The same, as far as `level`.
    pub(super) async fn suspension_to(&self, on: &Scope, level: &str) -> String {
        let names = on.segments();
        let mut body = json!({
            "organization": names[1], "level": level, "reason": "unpaid", "note": "ticket 4711",
        });
        if let Some(project) = names.get(3) {
            body["project"] = json!(project);
        }
        let key = Roles::default();
        let (status, _, made) = self.call(key, "POST", SUSPENSIONS, body).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        let made: Value = serde_json::from_str(&made).unwrap();
        made["uid"].as_str().unwrap().to_owned()
    }

    pub(super) async fn resume(&self, suspension: &str) {
        let uri = format!("{SUSPENSIONS}/{suspension}:resume");
        let why = json!({"reason": "paid"});
        let (status, _, body) = self.call(Roles::default(), "POST", &uri, why).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// Makes the suspension `suspension` say `deletes`, as the operator does.
    pub(super) async fn say(&self, suspension: &str, deletes: &str) {
        self.change(suspension, json!({"deletes": deletes})).await;
    }

    /// Makes the suspension `suspension` say what is in `body`.
    async fn change(&self, suspension: &str, mut body: Value) {
        let uri = format!("{SUSPENSIONS}/{suspension}");
        body["reason"] = json!("cleaning up");
        let (status, _, body) = self.call(Roles::default(), "PATCH", &uri, body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    async fn everything(&self) -> Vec<(Key, torngat_store::Versioned)> {
        self.store.export().await.unwrap()
    }
}

/// F8: a create, a change or a delete that was let in, then the suspension of its project or its
/// organization, then its write: it is refused, writes nothing, and says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_racing_a_suspension_is_refused() {
    for on in [web(), org()] {
        for asked in in_project() {
            let what = format!("{} {} on {on:?}", asked.0, asked.1);
            let e = Env::filled().await;
            e.grant(&on, "editor", "eddy").await;
            let before = e.values().await;
            let suspension = async || drop(e.suspension(&on).await);
            let (status, body) = e.call_then(e.user("eddy"), asked, suspension).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
            assert!(body.contains("SUSPENDED"), "{what}: {body}");
            assert_eq!(e.values().await, before, "{what}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// F10, F11: whoever may change something in what is suspended, the administrator's key too, is refused
/// and told by which suspension and why, never who made it nor the operator's note. Everything can
/// still be read. After the suspension ends it goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_customer_reads_and_is_told_why() {
    for on in [web(), org()] {
        let e = Env::filled().await;
        e.grant(&org(), "admin", "ann").await;
        let suspension = e.suspension(&on).await;
        let before = e.everything().await;
        let resource = crate::tenancy::path(&on);
        for (method, uri, body, _) in in_project() {
            let by_ann = e.call(e.user("ann"), method, uri, body.clone()).await;
            let by_key = e.call(Roles::default(), method, uri, body).await;
            assert_eq!(by_ann.0, StatusCode::FORBIDDEN, "{uri}: {}", by_ann.2);
            assert_eq!((by_ann.0, &by_ann.2), (by_key.0, &by_key.2), "{uri}");
            let told: Value = serde_json::from_str(&by_ann.2).unwrap();
            let message = format!("{resource} is suspended by the platform's operator: unpaid");
            assert_eq!(
                told["error"],
                json!({
                    "code": 403, "status": "PERMISSION_DENIED", "message": message,
                    "details": [{
                        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                        "reason": "SUSPENDED",
                        "domain": "api.torngat",
                        "metadata": {
                            "resource": resource, "suspension": suspension, "level": "stopped",
                            "suspension_reason": "unpaid",
                        },
                    }],
                })
            );
        }
        assert_eq!(e.everything().await, before, "{resource}");
        for uri in [
            "/v1/orgs/acme",
            "/v1/orgs/acme/suspensions",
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
            assert!(!body.contains("SUSPENDED"), "{uri}: {body}");
        }
        e.resume(&suspension).await;
        let (status, _, body) = e.call(e.user("ann"), "PATCH", NETWORK, labels()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        e.store.shutdown().await.unwrap();
    }
}

/// Whoever may not change it anyway is not told that it is suspended: a reader, someone with no role,
/// someone of another organization get the answer they got before, byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_is_not_told_to_whom_it_does_not_stop() {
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
    e.suspension(&org()).await;
    e.suspension(&web()).await;
    assert_eq!(ask().await, before);
    e.store.shutdown().await.unwrap();
}

/// F17: a suspension whose record cannot be read refuses the same, without a reason to tell, and the
/// operator resumes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_suspension_refuses() {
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
        let resume = format!("{SUSPENSIONS}:resume");
        let (status, _, body) = e.call(Roles::default(), "POST", &resume, of).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(ask().await.0, StatusCode::OK);
        e.store.shutdown().await.unwrap();
    }
}

/// An administrator of a suspended organization can stop an identity provider, which only takes access
/// away, and nothing else of it: not start it, change it, delete it or make another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_customer_can_still_stop_a_provider() {
    let e = Env::new().await;
    let mut corp = provider(&org(), Uuid::from_u128(9));
    corp["metadata"]["name"] = json!("corp");
    e.put(CORP_KEY, corp).await;
    e.grant(&org(), "admin", "ann").await;
    // Let in before the suspension and written after it: decided again, and it still goes through.
    let stop: Asked = (
        "POST",
        "/v1/orgs/acme/identityProviders/corp:disable",
        json!({}),
        CORP_KEY,
    );
    let suspension = async || drop(e.suspension(&org()).await);
    let (status, body) = e.call_then(e.user("ann"), stop.clone(), suspension).await;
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
        assert!(body.contains("SUSPENDED"), "{method} {uri}: {body}");
    }
    assert_eq!(e.everything().await, before);
    e.store.shutdown().await.unwrap();
}

/// No role is given or taken away on what is suspended, itself or by its organization's suspension, also by
/// a request that was let in before; the administrator's key is refused the same, and who has which
/// role is still read. After the suspension ends it goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_customer_gives_and_takes_no_role() {
    const ON_ORG: &str = "/v1/orgs/acme/roleBindings";
    const ON_WEB: &str = "/v1/orgs/acme/projects/web/roleBindings";
    for (suspended, on, all) in [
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
            let what = format!("{method} on {on:?}, suspended: {suspended:?}");
            let (reached, go) = e.store.pause_next_get(state_key(&on).unwrap());
            let suspension = async {
                reached.await.unwrap();
                let suspension = e.suspension(&suspended).await;
                drop(go);
                suspension
            };
            let let_in = e.call(e.user("ann"), method, uri, body.clone());
            let both = async { tokio::join!(let_in, suspension) };
            let both = tokio::time::timeout(Duration::from_secs(60), both).await;
            let ((status, _, told), suspension) = both.unwrap();
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {told}");
            assert!(told.contains("SUSPENDED"), "{what}: {told}");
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
            e.resume(&suspension).await;
        }
        let (status, _, body) = e.call(e.user("ann"), "DELETE", &one, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(given().await.len(), before.len() - 1);
        e.store.shutdown().await.unwrap();
    }
}

/// A suspended customer is told of the suspension, not of a limit that the request goes over too (#561), and
/// reads the limits and does not change them. After the suspension ends the limit is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_is_told_before_a_limit() {
    const LIMITS: &str = "/v1/orgs/acme/constraints";
    const VOLUME: &str = "/v1/orgs/acme/projects/web/volumes?volume_id=big";
    let e = Env::filled().await;
    e.grant(&org(), "admin", "ann").await;
    let ask = async |method: &str, uri: &str, body: &Value| {
        let (status, _, body) = e.call(e.user("ann"), method, uri, body.clone()).await;
        let body: Value = serde_json::from_str(&body).unwrap();
        (status.as_u16(), body)
    };
    let (_, none) = ask("GET", LIMITS, &json!(null)).await;
    let put = json!({"spec": {"storage": {"max_volume_gib": 1}}, "etag": none["etag"]});
    let (status, set) = ask("PUT", LIMITS, &put).await;
    assert_eq!(status, 200, "{set}");
    let volume = json!({"spec": {"volume_type": "fast", "size_gib": 2}});
    let mut looser = set.clone();
    looser["spec"]["storage"]["max_volume_gib"] = json!(2);
    let looser = json!({"spec": looser["spec"], "etag": set["etag"]});

    for on in [web(), org()] {
        let suspension = e.suspension(&on).await;
        let (status, told) = ask("POST", VOLUME, &volume).await;
        let reason = &told["error"]["details"][0]["reason"];
        assert_eq!(
            (status, reason),
            (403, &json!("SUSPENDED")),
            "{on:?}: {told}"
        );
        assert_eq!(ask("GET", LIMITS, &json!(null)).await, (200, set.clone()));
        if on == org() {
            let (status, told) = ask("PUT", LIMITS, &looser).await;
            let reason = &told["error"]["details"][0]["reason"];
            assert_eq!((status, reason), (403, &json!("SUSPENDED")), "{told}");
        }
        e.resume(&suspension).await;
        let (status, told) = ask("POST", VOLUME, &volume).await;
        let said = &told["error"]["status"];
        assert_eq!(
            (status, said),
            (400, &json!("CONSTRAINT_VIOLATED")),
            "{told}"
        );
    }
    let (status, set) = ask("PUT", LIMITS, &looser).await;
    assert_eq!(status, 200, "{set}");
    e.store.shutdown().await.unwrap();
}

/// An empty project marked for deletion before its organization is suspended is ended all the same, and
/// its key destroyed: a suspension of the organization does not put it back. One that has a volume by then
/// is refused and put back, and its key stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_project_marked_before_its_organization_s_suspension_is_ended() {
    for volume in [false, true] {
        let e = Env::new().await;
        e.grant(&org(), "admin", "ann").await;
        let of = uid(&e.store, &web()).await;
        let project = format!("/v1/orgs/acme/projects/web?uid={of}");
        let (marked, go) = e.store.pause_after_next_put(state_key(&web()).unwrap());
        let meanwhile = async {
            marked.await.unwrap();
            e.suspension(&org()).await;
            if volume {
                let left = json!({"metadata": {"name": "left"}});
                e.put("storage/orgs/acme/projects/web/volumes/left", left)
                    .await;
            }
            drop(go);
        };
        let delete = e.call(e.user("ann"), "DELETE", &project, json!({}));
        let both = async { tokio::join!(delete, meanwhile).0 };
        let both = tokio::time::timeout(Duration::from_secs(60), both).await;
        let (status, _, body) = both.unwrap();
        let state = e.value("tenancy/state/orgs/acme/projects/web").await;
        let key = e.value(&format!("keys/projects/{of}")).await;
        if volume {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(body.contains("is not empty"), "{body}");
            let state = crate::tenancy::state_now(&e.st, &web()).await.unwrap();
            assert_eq!(state.unwrap().0.state, Life::Active, "put back");
            assert_eq!(key, None, "no tombstone");
        } else {
            assert_eq!((status, state), (StatusCode::OK, None), "{body}");
            let key = ProjectKeyRecord::decode(of, &key.unwrap()).unwrap();
            assert!(matches!(key, ProjectKeyRecord::Destroyed { .. }), "{key:?}");
        }
        assert!(e.value("holds/orgs/acme").await.is_some());
        e.store.shutdown().await.unwrap();
    }
}

/// An organization's own roles, tags and deny rules are not made, changed, attached or deleted while it is
/// suspended, also by a request that was let in before, and are still read. A suspension of one of its
/// projects leaves them to it, that project's tags too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_organization_changes_no_role_tag_or_deny_rule_of_its_own() {
    const ROLES: &str = "/v1/orgs/acme/roles";
    const NEW: &str = "/v1/orgs/acme/roles?role_id=new";
    const OPS: &str = "/v1/orgs/acme/roles/ops";
    const KEYS: &str = "/v1/orgs/acme/tagKeys";
    const VALUES: &str = "/v1/orgs/acme/tagKeys/env/values";
    const PROD: &str = "/v1/orgs/acme/tagKeys/env/values/prod";
    const ENV: &str = "/v1/orgs/acme/tagKeys/env";
    const RULES: &str = "/v1/orgs/acme/denyRules";
    const OLD_RULE: &str = "/v1/orgs/acme/denyRules?deny_rule_id=old";
    const NEW_RULE: &str = "/v1/orgs/acme/denyRules?deny_rule_id=new";
    const RULE: &str = "/v1/orgs/acme/denyRules/old";
    const TAGS: &str = "/v1/orgs/acme/tagBindings";
    const WEB_TAGS: &str = "/v1/orgs/acme/projects/web/tagBindings";
    const WEB_TAGS_ALL: &str = "/v1/orgs/acme/projects/web/tagBindings?all=true";
    const WEB_TAG: &str = "/v1/orgs/acme/projects/web/tagBindings/env";
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    let role = json!({"permissions": ["network.networks.get"]});
    let on_web = e.suspension(&web()).await;
    let make = "/v1/orgs/acme/roles?role_id=ops";
    let env = json!({"name": "env", "values": [{"name": "prod"}]});
    let tag = json!({"key": "env", "value": "prod"});
    let rule = json!({"node": node(&org()), "spec": {
        "principals": [{"kind": "user", "provider": "idp", "id": "nobody"}],
        "permissions": ["network.networks.get"],
    }});
    for (uri, body) in [
        (make, role.clone()),
        (KEYS, env),
        (WEB_TAGS, tag.clone()),
        (OLD_RULE, rule.clone()),
    ] {
        let (status, _, body) = e.call(e.user("ann"), "POST", uri, body).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    }
    e.resume(&on_web).await;

    let own = ["roles", "tag-keys", "tags", "denyrules"].map(|of| given_on(&org(), of).unwrap());
    let own: Vec<_> = own.into_iter().chain(given_on(&web(), "tags")).collect();
    let stored = async || {
        let mut all = Vec::new();
        for of in &own {
            all.extend(e.store.list(of, None, 100).await.unwrap());
        }
        all
    };
    let before = stored().await;
    assert_eq!(before.len(), 4);
    for (method, uri, body) in [
        ("POST", NEW, role.clone()),
        ("PATCH", OPS, json!({"title": "Ops"})),
        ("DELETE", OPS, json!({})),
        ("POST", KEYS, json!({"name": "tier"})),
        ("POST", VALUES, json!({"name": "test"})),
        ("DELETE", PROD, json!({})),
        ("DELETE", ENV, json!({})),
        ("POST", TAGS, tag.clone()),
        ("DELETE", WEB_TAG, json!({})),
        ("DELETE", WEB_TAGS_ALL, json!({})),
        ("POST", NEW_RULE, rule.clone()),
        ("DELETE", RULE, json!({})),
    ] {
        let (reached, go) = e.store.pause_next_get(state_key(&org()).unwrap());
        let suspension = async {
            reached.await.unwrap();
            let suspension = e.suspension(&org()).await;
            drop(go);
            suspension
        };
        let let_in = e.call(e.user("ann"), method, uri, body.clone());
        let both = async { tokio::join!(let_in, suspension) };
        let both = tokio::time::timeout(Duration::from_secs(60), both).await;
        let ((status, _, told), suspension) = both.unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {told}");
        assert!(told.contains("SUSPENDED"), "{method} {uri}: {told}");
        let later = e.call(e.user("ann"), method, uri, body).await;
        assert_eq!((later.0, later.2), (status, told), "{method} {uri}");
        assert_eq!(stored().await, before, "{method} {uri}");
        for read in [ROLES, OPS, KEYS, ENV, TAGS, WEB_TAGS, RULES, RULE] {
            let status = e.status(e.user("ann"), "GET", read).await;
            assert_eq!(status, StatusCode::OK, "{read}, {method} {uri}");
        }
        e.resume(&suspension).await;
    }
    for uri in [OPS, WEB_TAG, ENV, RULE] {
        let (status, _, body) = e.call(e.user("ann"), "DELETE", uri, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    }
    assert!(stored().await.is_empty());
    e.store.shutdown().await.unwrap();
}

/// F25: an upload's parts and its finish are refused under a suspension; what was sent stays and can be
/// read, and the upload goes on after the suspension ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_waits_out_a_suspension() {
    let e = Env::new().await;
    e.upload().await;
    e.grant(&web(), "editor", "eddy").await;
    let ask = async |method, uri: &str| {
        let (status, _, body) = e.call(e.user("eddy"), method, uri, json!({})).await;
        (status, body)
    };
    let sent = ask("GET", UPLOAD).await;
    assert_eq!(sent.0, StatusCode::OK, "{}", sent.1);
    let suspension = e.suspension(&org()).await;
    let image = e.value(UPLOAD_KEY).await;
    let finish = format!("{UPLOAD}:finish");
    for (method, uri) in [("PUT", PART), ("POST", finish.as_str())] {
        let (status, body) = ask(method, uri).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
        assert!(body.contains("SUSPENDED"), "{uri}: {body}");
    }
    assert_eq!(ask("GET", UPLOAD).await, sent);
    assert_eq!(e.value(UPLOAD_KEY).await, image);
    e.resume(&suspension).await;
    let (status, body) = ask("PUT", PART).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.store.shutdown().await.unwrap();
}

/// F15, and a suspension goes by the name: what is under one is not deleted, by its own suspension or by its
/// organization's, so no later project of the name comes under it, nor escapes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_thing_is_not_deleted() {
    for on in [web(), org()] {
        let e = Env::new().await;
        e.grant(&org(), "admin", "ann").await;
        let of = uid(&e.store, &web()).await;
        let uri = format!("/v1/orgs/acme/projects/web?uid={of}");
        let suspension = e.suspension(&on).await;
        let before = e.everything().await;
        let (status, _, body) = e.call(e.user("ann"), "DELETE", &uri, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(body.contains("SUSPENDED"), "{body}");
        assert_eq!(e.everything().await, before);
        e.resume(&suspension).await;
        let (status, _, body) = e.call(e.user("ann"), "DELETE", &uri, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        e.store.shutdown().await.unwrap();
    }
}

/// The platform's own organization (#553) is suspended as any other: the administrator's key, the only
/// way in, is refused its changes there, and still suspends and resumes, on the platform's routes. Its
/// delete is no suspension's to refuse: it never passes, suspended or not. Asked of the operators' side, which
/// alone serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_platform_organization_is_suspended_as_any_other() {
    const SYSTEM: &str = "/v1/platform/organizations/system";
    const NEW: &str = "/v1/orgs/system/projects?project_id=tools";
    let e = Env::new().await;
    let made = crate::ensure_platform_organization(&e.store).await;
    assert_eq!(made.unwrap(), crate::PlatformOrganization::Made);
    let system = Scope::Organization {
        org: Name::new("system").unwrap(),
    };
    let new = json!({"spec": {}});
    let call = async |method: &str, uri: &str, body: Value| {
        let (side, key) = (Some(Side::Platform), Roles::default());
        e.call_on(side, true, key, method, uri, body).await
    };
    let (status, _, body) = call("POST", NEW, new.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let undeleted = async || {
        let (status, _, body) = call("DELETE", SYSTEM, json!({})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let own = "orgs/system is the platform's own organization";
        assert!(body.contains(own), "{body}");
    };
    undeleted().await;

    let suspension = e.suspension(&system).await;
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
        let (status, _, told) = call(method, uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {told}");
        assert!(told.contains("SUSPENDED"), "{uri}: {told}");
    }
    undeleted().await;
    assert_eq!(e.everything().await, before);
    let (status, _, body) = call("GET", "/v1/orgs/system/projects/tools", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    e.resume(&suspension).await;
    let (status, _, body) = call("PATCH", "/v1/orgs/system", labels()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.store.shutdown().await.unwrap();
}

/// #553: which side serves an organization is said before its suspension. On the customers' side a suspension
/// of the platform's own organization changes no answer, also on the one change that passes a suspension;
/// on the operators' side a suspension of a customer's changes none. Nobody is told of it there, not the
/// administrator's key either, which on the customers' side is told where the organization is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_side_tells_of_no_suspension_of_an_organization_it_does_not_serve() {
    const STOP: &str = "/v1/orgs/{org}/identityProviders/corp:disable";
    let e = Env::filled().await;
    crate::ensure_platform_organization(&e.store).await.unwrap();
    e.grant(&org(), "admin", "ada").await;
    let table = routes::table();
    let on_an_org = table.routes().iter();
    let on_an_org = on_an_org.filter(|r| r.path.starts_with("/v1/orgs/{org}"));
    // No role decides the exchange nor what is about one's own session: a key is told the same of every
    // organization, that it needs none.
    let of_a_session = |a| matches!(a, routes::Access::Exchange | routes::Access::Session);
    let by_no_role = |r: &routes::Route| of_a_session(r.access);
    let asked = on_an_org.map(|r| (r.verb.method(), r.path, by_no_role(r)));
    let mut asked: Vec<_> = asked.collect();
    asked.push((axum::http::Method::POST, STOP, false));
    assert!(asked.len() > 20, "{}", asked.len());
    let ask = async || {
        let mut told = Vec::new();
        for (side, org) in [(Side::Tenant, "system"), (Side::Platform, "acme")] {
            for (method, path, by_no_role) in &asked {
                let uri = path.replace("{org}", org).replace("{project}", "web");
                let uri = uri.replace(['{', '}'], "");
                let (only, method) = (Some(side), method.as_str());
                let by_key = Roles::default();
                let by_key = e.call_on(only, true, by_key, method, &uri, json!({})).await;
                let of_strangers = path.ends_with("/signIn")
                    || path.contains("/sessions/current:")
                    || path.starts_with("/v1/orgs/{org}/passkeys:")
                        && !path.ends_with(":removePasskey");
                if of_strangers && side == Side::Tenant {
                    // It looks at no credential, and nobody signs in so here.
                    assert_eq!(by_key.0, StatusCode::UNAUTHORIZED, "{method} {uri}");
                } else if *by_no_role && side == Side::Tenant {
                    assert_eq!(by_key.0, StatusCode::BAD_REQUEST, "{method} {uri}");
                } else {
                    assert_eq!(by_key.0, StatusCode::NOT_FOUND, "{method} {uri}");
                    let elsewhere = by_key.2.contains("under the name platform.torngat");
                    assert_eq!(elsewhere, side == Side::Tenant, "{uri}: {}", by_key.2);
                }
                told.push(by_key);
                for who in [e.user("ada"), As::operator("olga")] {
                    told.push(e.call_on(only, true, who, method, &uri, json!({})).await);
                }
            }
        }
        told
    };
    let before = ask().await;
    let system = Name::new("system").unwrap();
    e.suspension(&Scope::Organization { org: system }).await;
    e.suspension(&org()).await;
    assert_eq!(ask().await, before);
    e.store.shutdown().await.unwrap();
}

/// A suspension that allows deletes lets those through, of whoever may make them, and nothing else. With
/// another over the same thing that refuses them, or that cannot be read, they are refused, and the
/// refusal names that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_that_allows_deletes_lets_only_those_through() {
    for (on, other, other_key) in [
        (web(), org(), "holds/orgs/acme"),
        (org(), web(), "holds/orgs/acme/projects/web"),
    ] {
        let e = Env::filled().await;
        e.grant(&org(), "admin", "ann").await;
        e.grant(&org(), "viewer", "vera").await;
        let suspension = e.suspension(&on).await;
        e.say(&suspension, "allowed").await;
        let before = e.values().await;
        let refused = async |deletes: Option<(&Scope, Option<&str>)>| {
            for (method, uri, body, _) in in_project() {
                if method == "DELETE" && deletes.is_none() {
                    let status = e.call(e.user("vera"), method, uri, body).await.0;
                    assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
                    continue;
                }
                let (status, _, body) = e.call(e.user("ann"), method, uri, body).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
                let told: Value = serde_json::from_str(&body).unwrap();
                let about = &told["error"]["details"][0];
                assert_eq!(about["reason"], "SUSPENDED", "{method} {uri}: {body}");
                if let Some((by, id)) = deletes {
                    let about = &about["metadata"];
                    assert_eq!(about["resource"], crate::tenancy::path(by), "{body}");
                    assert_eq!(about["suspension"].as_str(), id, "{body}");
                }
            }
            assert_eq!(e.values().await, before, "{on:?}");
        };
        refused(None).await;
        let second = e.suspension(&other).await;
        refused(Some((&other, Some(&second)))).await;
        e.put(other_key, json!({"v": 2})).await;
        refused(Some((&other, None))).await;
        e.store
            .delete(at(other_key), torngat_store::Precondition::None)
            .await
            .unwrap();
        let second = e.suspension(&other).await;
        e.say(&second, "allowed").await;
        for (method, uri, body, _) in in_project().into_iter().filter(|a| a.0 == "DELETE") {
            let (status, _, body) = e.call(e.user("ann"), method, uri, body).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        }
        e.store.shutdown().await.unwrap();
    }
}

/// A delete let in while deletes were allowed, then the operator refuses them, then its write: it is
/// refused and writes nothing, under the suspension of its project or of its organization. So is the
/// mark of a project's delete, under its organization's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_racing_the_end_of_deletes_is_refused() {
    for on in [web(), org()] {
        for asked in in_project().into_iter().filter(|a| a.0 == "DELETE") {
            let what = format!("{} on {on:?}", asked.1);
            let e = Env::filled().await;
            e.grant(&on, "editor", "eddy").await;
            let suspension = e.suspension(&on).await;
            e.say(&suspension, "allowed").await;
            let before = e.values().await;
            let refuse = async || e.say(&suspension, "refused").await;
            let (status, body) = e.call_then(e.user("eddy"), asked, refuse).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {body}");
            assert!(body.contains("SUSPENDED"), "{what}: {body}");
            assert_eq!(e.values().await, before, "{what}");
            e.store.shutdown().await.unwrap();
        }
    }
    const WEB_STATE: &str = "tenancy/state/orgs/acme/projects/web";
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    let suspension = e.suspension(&org()).await;
    e.say(&suspension, "allowed").await;
    let before = e.value(WEB_STATE).await;
    let uri = format!(
        "/v1/orgs/acme/projects/web?uid={}",
        uid(&e.store, &web()).await
    );
    let asked = ("DELETE", &*uri.leak(), json!({}), WEB_STATE);
    let refuse = async || e.say(&suspension, "refused").await;
    let (status, body) = e.call_then(e.user("ann"), asked, refuse).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("SUSPENDED"), "{body}");
    assert_eq!(e.value(WEB_STATE).await, before);
    e.store.shutdown().await.unwrap();
}

/// What is suspended itself is never deleted, whatever its suspension allows, so the suspension is never left
/// for another object of the name. A project that only its organization's suspension is over can be, and
/// none is made of its name before the suspension ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_that_allows_deletes_keeps_what_it_is_on() {
    const PROJECTS: &str = "/v1/orgs/acme/projects?project_id=web";
    let e = Env::new().await;
    e.grant(&org(), "admin", "ann").await;
    let of = uid(&e.store, &web()).await;
    let project = format!("/v1/orgs/acme/projects/web?uid={of}");
    let on_web = e.suspension(&web()).await;
    e.say(&on_web, "allowed").await;
    let on_org = e.suspension(&org()).await;
    e.say(&on_org, "allowed").await;
    let before = e.everything().await;
    let refused = |(status, _, body): (StatusCode, axum::http::HeaderMap, String)| {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("is suspended by"), "{body}");
    };
    refused(e.call(e.user("ann"), "DELETE", &project, json!({})).await);
    for uri in [project.as_str(), "/v1/platform/organizations/acme"] {
        refused(e.call(Roles::default(), "DELETE", uri, json!({})).await);
    }
    assert_eq!(e.everything().await, before);

    e.resume(&on_web).await;
    let (status, _, body) = e.call(e.user("ann"), "DELETE", &project, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let make = async || {
        let spec = json!({"spec": {"display_name": "Web"}});
        let (status, _, body) = e.call(e.user("ann"), "POST", PROJECTS, spec).await;
        (status, body)
    };
    let (status, body) = make().await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("SUSPENDED"), "{body}");
    e.resume(&on_org).await;
    let (status, body) = make().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.store.shutdown().await.unwrap();
}

/// A suspension of changes alone refuses the same as one that stops, and says its level.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_of_changes_refuses_as_one_that_stops() {
    for on in [web(), org()] {
        let e = Env::filled().await;
        e.grant(&org(), "admin", "ann").await;
        let suspension = e.suspension(&on).await;
        e.change(&suspension, json!({"level": "changes"})).await;
        let before = e.values().await;
        let refused = async |level: &str, id: &str, deletes: bool| {
            for (method, uri, body, _) in in_project() {
                if method == "DELETE" && !deletes {
                    continue;
                }
                let (status, _, body) = e.call(e.user("ann"), method, uri, body).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
                let told: Value = serde_json::from_str(&body).unwrap();
                let about = &told["error"]["details"][0]["metadata"];
                assert_eq!(about["level"], level, "{method} {uri}: {body}");
                assert_eq!(about["suspension"], id, "{method} {uri}: {body}");
            }
            assert_eq!(e.values().await, before, "{on:?}");
        };
        refused("changes", &suspension, true).await;
        // Of a delete the refusal names the suspension that refuses deletes, of another change the one
        // that goes furthest, whichever is on the organization.
        let other = if on == web() { org() } else { web() };
        let second = e.suspension(&other).await;
        refused("stopped", &second, true).await;
        e.change(&second, json!({"deletes": "allowed"})).await;
        refused("stopped", &second, false).await;
        for (method, uri, body, _) in in_project() {
            if method == "DELETE" {
                let (_, _, body) = e.call(e.user("ann"), method, uri, body).await;
                assert!(body.contains(&suspension), "{uri}: {body}");
            }
        }
        e.change(&suspension, json!({"deletes": "allowed"})).await;
        for (method, uri, body, _) in in_project() {
            if method == "DELETE" {
                let (status, _, body) = e.call(e.user("ann"), method, uri, body).await;
                assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            }
        }
        e.store.shutdown().await.unwrap();
    }
}
