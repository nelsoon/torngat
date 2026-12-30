//! The platform's support asks an organization for access, and the organization answers (#552).

use std::sync::atomic::Ordering;

use torngat_api::access::MAX_OPEN_SUPPORT_REQUESTS;
use torngat_api::view::samples::SUPPORT_REQUEST_SHOWN;
use torngat_api::view::{SUPPORT_EDITOR_NOTICE, SUPPORT_VIEWER_NOTICE};
use torngat_iam::MAX_ACCESS_REQUEST_RECORD_LEN;

use super::super::super::troubleshoot::{CREATE, LIST, WHY, effects, question};
use super::approvals::{ON_ORG, ON_WEB, Timed};
use super::support::{assert_refused, by_key, labels, reads};
use super::*;

/// Where the operators ask `acme`.
const ASKS: &str = "/v1/platform/organizations/acme/accessRequests";

fn asks_at(id: &str) -> String {
    format!("iam/orgs/acme/supportrequests/{id}")
}

/// A request for `role` on the project `web`.
fn on_web(role: &str) -> Value {
    json!({"role": role, "node": node(&web()), "reason": "the disk of web is full"})
}

fn id_of(v: &Value) -> &str {
    text(v, "/uid")
}

/// Whether `v` has `name` anywhere, in a key or in a part of a value too, but for the values that are random and
/// can have its letters by chance: an etag, and what is wholly a uid or a key's fingerprint.
fn has_name(v: &Value, name: &str) -> bool {
    let is_fingerprint = |s: &str| {
        let hex = s.strip_prefix("torngatk1-sha256:");
        hex.is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    match v {
        Value::String(s) => s.contains(name) && Uuid::parse_str(s).is_err() && !is_fingerprint(s),
        Value::Array(all) => all.iter().any(|v| has_name(v, name)),
        Value::Object(all) => all
            .iter()
            .any(|(key, v)| key.contains(name) || (key != "etag" && has_name(v, name))),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// [`has_name`] is not misled by a random value, and finds a name wherever else it is.
#[test]
fn a_name_is_looked_for_past_what_is_random() {
    let id = "01a2c4fc-3ada-7029-9806-df558f4a17bd";
    let key = format!("torngatk1-sha256:{}", "ada0".repeat(16));
    let random = json!({"uid": id, "etag": "\"xadaw\"", "key": {"fingerprint": key}});
    assert!(!has_name(&random, "ada"), "{random}");
    for v in [
        json!("ada"),
        json!({"by": format!("user:orgs/acme/idp/\"ada\" of {id}")}),
        json!({"by": [{"id": "xadax"}]}),
        json!({"key": {"fingerprint": "torngatk1-sha256:ada"}}),
        json!({"ada": 1}),
    ] {
        assert!(has_name(&v, "ada"), "{v}");
    }
}

impl SignedIn {
    /// The operators' answer to `method uri body` of the administrator's key, which has this status.
    async fn operators(&self, (method, uri): (&str, &str), body: Value, status: u16) -> Value {
        let (got, _, v) = self.e.call(Roles::default(), method, uri, body).await;
        assert_eq!(got, status, "{method} {uri}: {v}");
        serde_json::from_str(&v).unwrap()
    }

    /// The id of a new request of support.
    async fn supports(&self, body: Value) -> String {
        id_of(&self.operators(("POST", ASKS), body, 200).await).to_owned()
    }

    async fn stored_support(&self, id: &str) -> Value {
        serde_json::from_slice(&self.e.raw(&asks_at(id)).await.value).unwrap()
    }

    /// How many requests of support are stored.
    async fn all_of_support(&self) -> usize {
        let prefix = given_on(&org(), "supportrequests").unwrap();
        let rows = self.e.store.list(&prefix, None, 1000).await.unwrap();
        rows.len()
    }
}

/// An administrator's key asks, and has nothing until an administrator of the organization approves; then
/// what was approved, for its time, and nothing once either side ends it. The customer reads that the
/// platform asked and what `editor` can do; the operators, which key asked and that it was approved, not by
/// whom.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_organization_lets_support_in() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.done("POST", NEW_NETWORK, network()).await;
    s.e.grant(&org(), "admin", "ada").await;
    let mut body = on_web("editor");
    body["reference"] = json!("ticket 1");
    body["seconds"] = json!(1800);
    let before = s.e.state(&org()).await;
    let made = s.operators(("POST", ASKS), body, 200).await;
    let after = s.e.state(&org()).await;
    assert_eq!(after.value, before.value);
    assert!(after.revision > before.revision);
    assert_eq!(made["state"], "pending");
    assert_eq!(made["reason"], "the disk of web is full");
    assert_eq!(made["reference"], "ticket 1");
    let want = json!({
        "role": "editor", "node": node(&web()), "node_uid": uid(&s.e.store, &web()).await,
        "seconds": 1800,
    });
    assert_eq!(made["asked"], want);
    let at = |field: &str| {
        let form = &time::format_description::well_known::Rfc3339;
        time::OffsetDateTime::parse(text(&made, field), form).unwrap()
    };
    let waits = at("/answer_by") - at("/request_time");
    assert_eq!(waits, time::Duration::days(4));
    let known: BTreeSet<_> = SUPPORT_REQUEST_SHOWN.iter().map(|p| (*p).into()).collect();
    assert!(paths(&made).is_subset(&known), "{made}");
    let id = id_of(&made).to_owned();
    let theirs = format!("{ASKS}/{id}");
    let read = s.operators(("GET", &theirs), json!(null), 200).await;
    assert_eq!(read, made);
    assert_refused(s, ("GET", NETWORKS), json!(null)).await;

    let ada = s.signed("ada").await;
    let seen = s.looks(&ada, &of(&id), 200).await;
    assert_eq!(seen["kind"], "support");
    assert_eq!(seen["asker"], json!({"kind": "platform"}));
    assert_eq!(seen["notice"], SUPPORT_EDITOR_NOTICE);
    assert!(seen.get("eligibility").is_none(), "{seen}");
    assert_eq!(
        s.looks(&ada, ALL, 200).await,
        json!({"items": [seen.clone()]})
    );

    let given = s.says("ada", (&id, "approve"), json!({}), 200).await;
    assert_eq!(given["state"], "active");
    assert_eq!(given["approved"]["who"], person("ada"));
    assert!(given.get("notice").is_none(), "{given}");
    assert_eq!(by_key(s, ("PATCH", NETWORK), labels()).await.0, 200);
    assert_refused(s, ("GET", "/v1/orgs/acme/projects"), json!(null)).await;
    let binding = &s.approved_at(ON_WEB).await[0];
    assert_eq!(
        binding["spec"]["principal"],
        json!({"kind": "platform_support"})
    );
    assert_eq!(binding["metadata"]["request"], json!(id));
    let read = s.operators(("GET", &theirs), json!(null), 200).await;
    assert_eq!(read["approved"]["role"], "editor");
    assert_eq!(read["approved"]["until"], given["approved"]["until"]);
    assert!(!has_name(&read, "ada"), "{read}");

    // Either side ends it: support itself first.
    let end = format!("{theirs}:revoke");
    let over = s.operators(("POST", &end), json!({}), 200).await;
    assert_eq!(over["ended"]["cause"], "ended");
    assert!(over["ended"]["key"]["fingerprint"].is_string(), "{over}");
    assert_refused(s, ("GET", NETWORKS), json!(null)).await;
    assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
    let seen = s.looks(&ada, &of(&id), 200).await;
    assert_eq!(seen["ended"]["who"], json!({"kind": "platform"}));

    let id = s.supports(on_web("viewer")).await;
    let seen = s.looks(&ada, &of(&id), 200).await;
    assert_eq!(seen["notice"], SUPPORT_VIEWER_NOTICE);
    s.says("ada", (&id, "approve"), json!({}), 200).await;
    assert_eq!(reads(s, NETWORKS).await.0, 200);
    assert_refused(s, ("PATCH", NETWORK), labels()).await;
    s.says("ada", (&id, "revoke"), json!({}), 200).await;
    assert_refused(s, ("GET", NETWORKS), json!(null)).await;
    let one = format!("{ASKS}/{id}");
    let read = s.operators(("GET", &one), json!(null), 200).await;
    assert_eq!(read["ended"]["cause"], "ended");
    assert!(read["ended"].get("key").is_none(), "{read}");
    assert!(!has_name(&read, "ada"), "{read}");

    // Its role binding is removed as any other, which its request says.
    let id = s.supports(on_web("viewer")).await;
    let given = s.says("ada", (&id, "approve"), json!({}), 200).await;
    let binding = format!("{ON_WEB}/{}", text(&given, "/approved/binding"));
    s.has(&ada, ("DELETE", &binding), json!({}), 200).await;
    assert_refused(s, ("GET", NETWORKS), json!(null)).await;
    let seen = s.looks(&ada, &of(&id), 200).await;
    assert_eq!(seen["ended"]["cause"], "binding_removed");
    t.s.end().await;
}

/// Who answers has the permission on the organization, is a person of it, and to approve holds what is
/// given. Anyone else is told what they are told of a request that is not there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_answers_support() {
    let s = SignedIn::with_app().await;
    s.e.grant(&org(), "editor", "eve").await;
    s.e.grant(&web(), "admin", "walt").await;
    s.e.role("answers", 43, &["iam.accessRequests.approveSupport"])
        .await;
    s.e.give_own(ON_ORG, "answers", "cid").await;
    let admin = super::super::super::accounts::acme_s("admin", "app");
    s.e.done("POST", ON_ORG, admin).await;
    let id = s.supports(on_web("viewer")).await;
    let refused = s.says("x", ("none", "approve"), json!({}), 403).await;
    for who in ["x", "eve", "walt"] {
        for how in ["approve", "deny"] {
            let v = s.says(who, (&id, how), json!({}), 403).await;
            assert_eq!(v, refused, "{who} {how}");
        }
        s.looks(&s.signed(who).await, &of(&id), 403).await;
    }
    for how in ["approve", "deny"] {
        let uri = format!("{ALL}/{id}:{how}");
        let by = super::super::account::by(1, "POST", &uri, json!({}));
        let (status, _, v) = s.send(by).await;
        assert_eq!((status.as_u16(), &v), (403, &refused), "{how}");
        s.operators(("POST", &uri), json!({}), 403).await;
    }
    // Who holds less than the role gives none of it, and can deny.
    let v = s.says("cid", (&id, "approve"), json!({}), 403).await;
    assert_ne!(v, refused);
    assert_eq!(s.stored_support(&id).await["approved"], json!(null));
    let v = s.says("cid", (&id, "deny"), json!({}), 200).await;
    assert_eq!(v["ended"]["cause"], "denied");
    let one = format!("{ASKS}/{id}");
    let read = s.operators(("GET", &one), json!(null), 200).await;
    assert_eq!(read["ended"]["cause"], "denied");
    assert!(!has_name(&read, "cid"), "{read}");
    s.end().await;
}

/// A local user with `admin` answers as anybody of the organization, which reads their name; the operators read
/// neither that nor who they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_user_answers_support() {
    let t = Timed::new().await;
    let s = &t.s;
    let lou = s.local_user("lou").await;
    let who = super::super::local::local(None, lou.uid());
    s.gives(ON_ORG, "admin", who).await;
    let session = s.session_of(&lou).await;
    let id = s.supports(on_web("viewer")).await;
    let approve = format!("{ALL}/{id}:approve");
    let given = s.has(&session, ("POST", &approve), json!({}), 200).await;
    assert_eq!(given["approved"]["who"]["id"], json!(lou.uid().to_string()));
    let is_lou = json!([{"id": lou.uid(), "name": "lou", "state": "active"}]);
    assert_eq!(given["local_users"], is_lou);
    assert_eq!(reads(s, NETWORKS).await.0, 200);
    let one = format!("{ASKS}/{id}");
    for (method, uri) in [
        ("GET", ASKS),
        ("GET", &one),
        ("POST", &format!("{one}:revoke")),
    ] {
        let body = if method == "GET" {
            json!(null)
        } else {
            json!({})
        };
        let read = s.operators((method, uri), body, 200).await.to_string();
        assert!(read.contains(&id), "{read}");
        for of_theirs in ["local_users", "\"lou\"", &lou.uid().to_string()] {
            assert!(!read.contains(of_theirs), "{method} {uri}: {read}");
        }
    }
    t.s.end().await;
}

/// Somebody who has `admin` for a time lets support in, as they give any role to others (Q838). What they
/// approved goes on after their own time, to its own end; then they approve nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_temporary_admin_lets_support_in() {
    let t = Timed::new().await;
    let s = &t.s;
    s.admin_for_an_hour().await;
    let mut two_hours = on_web("viewer");
    two_hours["seconds"] = json!(7200);
    let id = s.supports(two_hours).await;
    let late = s.supports(on_web("viewer")).await;
    let given = s.says("ann", (&id, "approve"), json!({}), 200).await;
    assert_eq!(given["approved"]["who"], person("ann"));
    assert_eq!(reads(s, NETWORKS).await.0, 200);
    t.later.store(3600, Ordering::SeqCst);
    assert_eq!(s.networks("ann").await, 403);
    s.says("ann", (&late, "approve"), json!({}), 403).await;
    assert_eq!(s.stored_support(&late).await["approved"], json!(null));
    assert_eq!(reads(s, NETWORKS).await.0, 200);
    t.later.store(7200, Ordering::SeqCst);
    assert_refused(s, ("GET", NETWORKS), json!(null)).await;
    t.s.end().await;
}

/// What is approved is what was asked or less: `viewer` for `editor`, a shorter time, a project of the
/// organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_never_gives_support_more() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.done("POST", NEW_NETWORK, network()).await;
    s.e.grant(&org(), "admin", "ada").await;
    let id = s.supports(json!({"reason": "a look around"})).await;
    for (body, status) in [
        (json!({"role": "editor"}), 400),
        (json!({"role": "admin"}), 400),
        (json!({"seconds": 3601}), 400),
        (
            json!({"node": {"kind": "project", "org": "beta", "project": "web"}}),
            400,
        ),
    ] {
        s.says("ada", (&id, "approve"), body, status).await;
    }
    assert_eq!(s.stored_support(&id).await["approved"], json!(null));
    let less = json!({"node": node(&web()), "seconds": 300, "role": "viewer"});
    let given = s.says("ada", (&id, "approve"), less, 200).await;
    assert_eq!(given["approved"]["seconds"], 300);
    assert_eq!(s.approved_at(ON_ORG).await.len(), 0);
    assert_eq!(reads(s, NETWORKS).await.0, 200);
    assert_refused(s, ("GET", "/v1/orgs/acme/projects"), json!(null)).await;
    s.says("ada", (&id, "revoke"), json!({}), 200).await;

    let id = s.supports(on_web("editor")).await;
    let viewer = json!({"role": "viewer"});
    let given = s.says("ada", (&id, "approve"), viewer, 200).await;
    assert_eq!(given["asked"]["role"], "editor");
    assert_eq!(given["approved"]["role"], "viewer");
    assert_refused(s, ("PATCH", NETWORK), labels()).await;
    t.s.end().await;
}

/// What an organization is asked for: its own places, one of the two roles, and only one that could approve.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_support_asks_for() {
    let s = SignedIn::new().await;
    testing::write_project(&s.e.store, "beta", "web").await;
    let with = |field: &str, to: Value| {
        let mut body = on_web("viewer");
        body[field] = to;
        body
    };
    let at = |kind: &str, org: &str, name: &str| json!({"kind": kind, "org": org, kind: name});
    for (body, status) in [
        (with("role", json!("admin")), 400),
        (with("role", json!("auditor")), 400),
        (with("reason", json!("")), 400),
        (with("seconds", json!(86_401)), 400),
        (with("node", at("project", "beta", "web")), 400),
        (with("node", at("project", "acme", "none")), 404),
        (with("node", at("folder", "acme", "eng")), 400),
        (with("node", json!({"kind": "platform"})), 400),
    ] {
        s.operators(("POST", ASKS), body, status).await;
    }
    let body = on_web("viewer");
    for (org, status) in [("system", 400), ("none", 404)] {
        let uri = format!("/v1/platform/organizations/{org}/accessRequests");
        s.operators(("POST", &uri), body.clone(), status).await;
    }
    for (of, asks) in [
        (org(), json!({"reason": "a look"})),
        (web(), on_web("viewer")),
    ] {
        let suspension = s.e.suspension_to(&of, "changes").await;
        let v = s.operators(("POST", ASKS), asks.clone(), 403).await;
        assert_eq!(*reason(&v), "SUSPENDED");
        s.e.resume(&suspension).await;
        s.operators(("POST", ASKS), asks, 200).await;
    }
    assert_eq!(s.all_of_support().await, 2);
    s.end().await;
}

/// While the organization is suspended nothing is approved, and a request is denied and an access ended by its
/// people as by the operators.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_organization_ends_the_access_of_support_and_approves_none() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let mut ids = Vec::new();
    for _ in 0..5 {
        ids.push(s.supports(on_web("viewer")).await);
    }
    for id in &ids[..2] {
        s.says("ada", (id, "approve"), json!({}), 200).await;
    }
    s.e.suspension_to(&org(), "changes").await;
    let v = s.says("ada", (&ids[2], "approve"), json!({}), 403).await;
    assert_eq!(*reason(&v), "SUSPENDED");
    s.says("ada", (&ids[2], "deny"), json!({}), 200).await;
    s.says("ada", (&ids[3], "cancel"), json!({}), 200).await;
    s.says("ada", (&ids[0], "revoke"), json!({}), 200).await;
    let end = |id: &str, how: &str| format!("{ASKS}/{id}:{how}");
    s.operators(("POST", &end(&ids[1], "revoke")), json!({}), 200)
        .await;
    s.operators(("POST", &end(&ids[4], "cancel")), json!({}), 200)
        .await;
    assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
    assert_refused(s, ("GET", NETWORKS), json!(null)).await;
    t.s.end().await;
}

/// The operators reach what support asked for and nothing that a member did, by its id neither; the
/// customer's list has both, page by page in the order in which they were asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_side_lists_its_requests() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "auditor", "aud").await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let ann = s.signed("ann").await;
    let (mut all, mut of_support) = (Vec::new(), Vec::new());
    for is_member in [true, false, false, true, true, false] {
        if is_member {
            let made = s.wants(&ann, asked(&by), 200).await;
            all.push(id_of(&made).to_owned());
        } else {
            of_support.push(s.supports(on_web("viewer")).await);
            all.push(of_support.last().unwrap().clone());
        }
    }
    let listed = |v: &Value| -> Vec<String> {
        let items = v["items"].as_array().unwrap().iter();
        items.map(|one| id_of(one).to_owned()).collect()
    };
    let aud = s.signed("aud").await;
    assert_eq!(listed(&s.looks(&aud, ALL, 200).await), all);
    for size in 1..=7 {
        let (mut found, mut after) = (Vec::new(), String::new());
        for _ in 0..all.len() + 1 {
            let page = s
                .looks(&aud, &format!("{ALL}?page_size={size}{after}"), 200)
                .await;
            let items = listed(&page);
            assert!(items.len() <= size, "{page}");
            found.extend(items);
            match page["next_page_token"].as_str() {
                Some(token) => after = format!("&page_token={token}"),
                None => break,
            }
        }
        assert_eq!(found, all, "{size}");
    }
    // Support's concern nobody who may not list them.
    let hers = [&all[0], &all[3], &all[4]].map(String::clone);
    assert_eq!(listed(&s.looks(&ann, ALL, 200).await), hers);

    let theirs = s.operators(("GET", ASKS), json!(null), 200).await;
    assert_eq!(listed(&theirs), of_support);
    for (method, how) in [("GET", ""), ("POST", ":cancel"), ("POST", ":revoke")] {
        let uri = format!("{ASKS}/{}{how}", all[0]);
        s.operators((method, &uri), json!({}), 404).await;
    }
    let none = "/v1/platform/organizations/none/accessRequests";
    s.operators(("GET", none), json!(null), 404).await;
    s.end().await;
}

/// No more than eight wait or run at once, one that cannot be read counted, whoever has the key. Members'
/// are not among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_number_of_open_requests_of_support_is_exact() {
    let s = SignedIn::new().await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    s.wants(&s.signed("ann").await, asked(&by), 200).await;
    s.e.put(&asks_at("damaged"), json!({"v": 7})).await;
    let mut last = String::new();
    for _ in 2..MAX_OPEN_SUPPORT_REQUESTS {
        last = s.supports(on_web("viewer")).await;
    }
    let one = || s.e.call(Roles::default(), "POST", ASKS, on_web("viewer"));
    let (first, second) = tokio::join!(one(), one());
    let mut told = [first.0.as_u16(), second.0.as_u16()];
    told.sort_unstable();
    assert_eq!(told, [200, 400], "{} {}", first.2, second.2);
    let full = s.operators(("POST", ASKS), on_web("viewer"), 400).await;
    assert!(text(&full, "/error/message").contains("orgs/acme has 8"));
    for id in ["damaged", &last] {
        let end = format!("{ASKS}/{id}:cancel");
        s.operators(("POST", &end), json!({}), 200).await;
        s.operators(("POST", ASKS), on_web("viewer"), 200).await;
    }
    s.end().await;
}

/// A request that was approved and cannot be read leaves no access behind: the cancel of either side that
/// removes it takes its role binding away too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_of_support_that_cannot_be_read_leaves_no_access() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    for by_operators in [true, false] {
        let id = s.supports(on_web("viewer")).await;
        s.says("ada", (&id, "approve"), json!({}), 200).await;
        s.e.put(&asks_at(&id), json!({"v": 7})).await;
        assert_eq!(reads(s, NETWORKS).await.0, 200);
        s.says("ada", (&id, "approve"), json!({}), 403).await;
        let end = format!("{ASKS}/{id}:cancel");
        let gone = if by_operators {
            s.operators(("POST", &end), json!({}), 200).await
        } else {
            s.says("ada", (&id, "cancel"), json!({}), 200).await
        };
        assert_eq!(gone["state"], "unreadable");
        assert_refused(s, ("GET", NETWORKS), json!(null)).await;
        assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
        assert_eq!(s.all_of_support().await, 0);
    }
    t.s.end().await;
}

/// An approval and the operators' cancel at once: one of them counts. There is an access exactly when it was
/// approved. Whoever approves can be told to send it again, as what they hold is read again too: nothing was
/// written then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_of_support_and_a_cancel_at_once_make_one() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    for _ in 0..4 {
        let id = s.supports(on_web("viewer")).await;
        let approve = format!("{ALL}/{id}:approve");
        let end = format!("{ASKS}/{id}:cancel");
        let (approved, cancelled) = tokio::join!(
            s.send(request("POST", &approve, &ada, json!({}))),
            s.e.call(Roles::default(), "POST", &end, json!({})),
        );
        let told = (approved.0.as_u16(), cancelled.0.as_u16());
        let is_approved = told == (200, 400);
        assert!(
            is_approved || matches!(told, (400 | 503, 200)),
            "{approved:?} {cancelled:?}"
        );
        assert_eq!(s.approved_at(ON_WEB).await.len(), usize::from(is_approved));
        if is_approved {
            s.says("ada", (&id, "revoke"), json!({}), 200).await;
        }
    }
    t.s.end().await;
}

/// A suspension made after the gate let the approval in refuses it all the same: nothing is given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_of_support_racing_a_suspension_gives_nothing() {
    for suspended in [org(), web()] {
        let t = Timed::new().await;
        let s = &t.s;
        s.e.grant(&org(), "admin", "ada").await;
        let id = s.supports(on_web("viewer")).await;
        let ada = s.signed("ada").await;
        let (reached, go) = s.e.store.pause_after_next_get(at(&asks_at(&id)));
        let overtaken = async {
            reached.await.unwrap();
            s.e.suspension_to(&suspended, "changes").await;
            drop(go);
        };
        let req = request("POST", &format!("{ALL}/{id}:approve"), &ada, json!({}));
        let ((status, _, v), ()) = tokio::join!(s.send(req), overtaken);
        assert_eq!(status, 403, "{suspended:?}: {v}");
        assert_eq!(*reason(&v), "SUSPENDED", "{v}");
        assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
        assert_eq!(s.stored_support(&id).await["approved"], json!(null));
        t.s.end().await;
    }
}

/// The operators' program writes support's requests, so what one says after it was approved decides nothing
/// of what ends: `:revoke` of either side finds the access by the id of its request, and removes no other role
/// binding, whichever the request names. `forge` makes of the request, which names one of the
/// organization's own administrator, what a taken-over program would; `None` deletes it.
async fn a_revoke_ends_it(forge: Option<fn(&mut Value)>) {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let hers = s.e.grant(&org(), "admin", "ann").await;
    let hers = hers.rsplit_once('/').unwrap().1;
    for by_operators in [true, false] {
        let id = s.supports(json!({"reason": "a look around"})).await;
        s.says("ada", (&id, "approve"), json!({}), 200).await;
        let mut stored = s.stored_support(&id).await;
        stored["approved"]["binding"] = json!(hers);
        if let Some(forge) = forge {
            forge(&mut stored);
            s.e.put(&asks_at(&id), stored.clone()).await;
        } else {
            s.e.delete(&asks_at(&id)).await;
        }
        let is_read = forge.is_some() && stored["v"] == 1;
        assert_eq!(reads(s, NETWORKS).await.0, 200);
        let end = format!("{ASKS}/{id}:revoke");
        let revoke = async |status: u16| match by_operators {
            true => s.operators(("POST", &end), json!({}), status).await,
            false => s.says("ada", (&id, "revoke"), json!({}), status).await,
        };
        let v = revoke(200).await;
        assert_eq!(v["state"], if is_read { "ended" } else { "unreadable" });
        assert_refused(s, ("GET", NETWORKS), json!(null)).await;
        assert_eq!(s.approved_at(ON_ORG).await.len(), 0);
        assert_eq!(s.networks("ann").await, 200);
        // It says who ended it now, in place of what was forged; one that cannot be read is removed.
        let left = s.e.store.get(&at(&asks_at(&id))).await.unwrap();
        assert_eq!(left.is_some(), is_read);
        if is_read {
            let ended = s.stored_support(&id).await["ended"].take();
            assert_eq!(ended["cause"] == "cancelled", stored["approved"].is_null());
            assert_ne!(ended["who"], json!(person("ann")));
        }
        revoke(if is_read { 400 } else { 404 }).await;
    }
    t.s.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_removes_no_other_role_binding_than_support_s() {
    a_revoke_ends_it(Some(|_| {})).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_ends_the_access_of_a_request_that_says_it_is_over() {
    a_revoke_ends_it(Some(|r| {
        r["ended"] = json!({
            "cause": "ended", "by": "ann", "who": person("ann"), "time": r["approved"]["time"],
        });
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_ends_the_access_of_a_request_that_says_it_waits() {
    a_revoke_ends_it(Some(|r| {
        drop(r.as_object_mut().unwrap().remove("approved"))
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_ends_the_access_of_a_request_that_cannot_be_read() {
    a_revoke_ends_it(Some(|r| *r = json!({"v": 7}))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_ends_the_access_of_a_request_that_is_gone() {
    a_revoke_ends_it(None).await;
}

/// How somebody ends an access of support.
#[derive(Debug, Clone, Copy)]
enum Ending {
    /// `:revoke`, on the operators' side.
    ByOperators,
    /// `:revoke`, on the customers' side.
    ByCustomer,
    /// The delete of its role binding.
    OfBinding,
}

/// Its name, what support asks for, where the role binding is, and what is changed in the request.
type Forgery = (&'static str, Value, &'static str, fn(&mut Value));

/// Lengthens the text at `at`, so that all of `record` is just under what is read.
fn lengthen(record: &mut Value, at: &str) {
    let room = MAX_ACCESS_REQUEST_RECORD_LEN - serde_json::to_vec(record).unwrap().len() - 8;
    let text = record.pointer_mut(at).unwrap();
    *text = json!(format!("{}{}", text.as_str().unwrap(), "x".repeat(room)));
}

/// Another uid, the same at each `at`.
fn other_uid(record: &mut Value, at: &[&str]) {
    let uid = json!(Uuid::now_v7());
    for at in at {
        *record.pointer_mut(at).unwrap() = uid.clone();
    }
}

/// What the operators' program wrote into a request never decides whether the access ends: not when it leaves
/// no room to say how it ended, nor when it names another organization or place. Every forgery is tried, and
/// all that went wrong is said at the end.
async fn a_forged_request_ends(ending: Ending) {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let everywhere = || json!({"reason": "a look around"});
    let forgeries: [Forgery; 5] = [
        ("by", everywhere(), ON_ORG, |r| lengthen(r, "/approved/by")),
        ("who", everywhere(), ON_ORG, |r| {
            lengthen(r, "/approved/who/id")
        }),
        ("organization", everywhere(), ON_ORG, |r| {
            other_uid(r, &["/org_uid", "/asked/node_uid", "/approved/node_uid"])
        }),
        ("project", on_web("viewer"), ON_WEB, |r| {
            other_uid(r, &["/org_uid"]);
            other_uid(r, &["/asked/node_uid", "/approved/node_uid"]);
        }),
        ("folder", everywhere(), ON_ORG, |r| {
            r["approved"]["node"] = json!({"kind": "folder", "org": "acme", "folder": "eng"});
        }),
    ];
    let mut wrong = Vec::new();
    for (forged, body, on, forge) in forgeries {
        let id = s.supports(body).await;
        s.says("ada", (&id, "approve"), json!({}), 200).await;
        let binding = s.approved_at(on).await.remove(0);
        let binding = format!("{on}/{}", text(&binding, "/metadata/uid"));
        let mut stored = s.stored_support(&id).await;
        forge(&mut stored);
        s.e.put(&asks_at(&id), stored).await;
        assert_eq!(reads(s, NETWORKS).await.0, 200, "{forged}");

        let customers = async |method: &str, uri: &str| {
            let ada = s.signed("ada").await;
            let (status, _, v) = s.send(request(method, uri, &ada, json!({}))).await;
            (status.as_u16(), v.to_string())
        };
        let (status, said) = match ending {
            Ending::ByOperators => {
                let uri = format!("{ASKS}/{id}:revoke");
                let all = Roles::default();
                let (status, _, v) = s.e.call(all, "POST", &uri, json!({})).await;
                (status.as_u16(), v)
            }
            Ending::ByCustomer => customers("POST", &format!("{ALL}/{id}:revoke")).await,
            Ending::OfBinding => customers("DELETE", &binding).await,
        };
        let is_left = !s.approved_at(on).await.is_empty();
        if status != 200 || is_left {
            wrong.push(format!("{forged}: {status}, left: {is_left}: {said}"));
        }
        // For the next one.
        s.e.delete(&asks_at(&id)).await;
        if is_left {
            assert_eq!(customers("DELETE", &binding).await.0, 200, "{forged}");
        }
        assert_refused(s, ("GET", NETWORKS), json!(null)).await;
        assert_eq!(s.networks("ada").await, 200, "{forged}");
    }
    assert!(wrong.is_empty(), "{ending:?}: {wrong:#?}");
    t.s.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_by_the_operators_ends_the_access_of_a_forged_request() {
    a_forged_request_ends(Ending::ByOperators).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_by_the_customer_ends_the_access_of_a_forged_request() {
    a_forged_request_ends(Ending::ByCustomer).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_of_the_role_binding_ends_the_access_of_a_forged_request() {
    a_forged_request_ends(Ending::OfBinding).await;
}

/// An id is taken in the one form that it is given out in: in another it is no request, and nothing ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_takes_the_id_in_one_form() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let id = s.supports(on_web("viewer")).await;
    s.says("ada", (&id, "approve"), json!({}), 200).await;
    for (other, status) in [(id.replace('-', ""), 404), (id.to_uppercase(), 400)] {
        s.says("ada", (&other, "revoke"), json!({}), status).await;
        let end = format!("{ASKS}/{other}:revoke");
        s.operators(("POST", &end), json!({}), status).await;
    }
    assert_eq!(s.approved_at(ON_WEB).await.len(), 1);
    s.says("ada", (&id, "revoke"), json!({}), 200).await;
    assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
    t.s.end().await;
}

/// The role binding that a request names is looked at first, so an access ends while others search the
/// organization, which goes in turns. When the request names another one, it is searched for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_waits_for_no_search() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let id = s.supports(on_web("viewer")).await;
    s.says("ada", (&id, "approve"), json!({}), 200).await;
    let turn = s.e.st.loads.search(&org()).unwrap();
    let stored = s.stored_support(&id).await;
    let mut forged = stored.clone();
    other_uid(&mut forged, &["/approved/binding"]);
    s.e.put(&asks_at(&id), forged).await;
    s.says("ada", (&id, "revoke"), json!({}), 429).await;
    s.e.put(&asks_at(&id), stored).await;
    s.says("ada", (&id, "revoke"), json!({}), 200).await;
    assert_eq!(s.approved_at(ON_WEB).await.len(), 0);
    drop(turn);
    t.s.end().await;
}

/// The log says of a revocation whether its request was there: one that is gone is not one that cannot be
/// read.
#[tokio::test]
async fn a_revoke_says_what_became_of_the_request() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    for (is_gone, said) in [(true, "its request is gone"), (false, "it cannot be read")] {
        let id = s.supports(on_web("viewer")).await;
        s.says("ada", (&id, "approve"), json!({}), 200).await;
        match is_gone {
            true => s.e.delete(&asks_at(&id)).await,
            false => s.e.put(&asks_at(&id), json!({"v": 7})).await,
        }
        let (_set, lines) = crate::places::tests::logged("with its role binding");
        s.says("ada", (&id, "revoke"), json!({}), 200).await;
        let lines = lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains(said) && lines[0].contains(&id),
            "{lines:?}"
        );
    }
    t.s.end().await;
}

/// A request that was approved and is made to look as if it waited gives no second access, and the one that
/// it gave ends with it when it is cancelled or denied: for who may revoke too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_of_support_is_approved_once() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let some = ["cancel", "approveSupport"].map(|p| format!("iam.accessRequests.{p}"));
    let some: Vec<_> = some.iter().map(String::as_str).collect();
    s.e.role("answers", 43, &some).await;
    s.e.give_own(ON_ORG, "answers", "cid").await;
    for how in ["cancel", "deny"] {
        let id = s.supports(on_web("viewer")).await;
        s.says("ada", (&id, "approve"), json!({}), 200).await;
        let mut stored = s.stored_support(&id).await;
        stored.as_object_mut().unwrap().remove("approved");
        stored["asked"]["role"] = json!("editor");
        s.e.put(&asks_at(&id), stored).await;
        let v = s.says("ada", (&id, "approve"), json!({}), 400).await;
        let said = text(&v, "/error/message");
        assert!(said.contains("is approved once"), "{said}");
        assert_eq!(s.approved_at(ON_WEB).await.len(), 1);

        s.says("cid", (&id, how), json!({}), 403).await;
        assert_eq!(reads(s, NETWORKS).await.0, 200, "{how}");
        s.says("ada", (&id, how), json!({}), 200).await;
        assert_refused(s, ("GET", NETWORKS), json!(null)).await;
        assert_eq!(s.approved_at(ON_WEB).await.len(), 0, "{how}");
    }
    t.s.end().await;
}

/// Whoever approves with the etag of what they read approves that: a request that was changed since is not
/// approved, of support as of a member.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_approved_is_what_was_read() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let ann = s.signed("ann").await;
    let of_ann = text(&s.wants(&ann, asked(&by), 200).await, "/uid").to_owned();
    let of_support = s.supports(on_web("viewer")).await;
    for (who, id, key, change) in [
        ("bob", &of_ann, stored_at(&of_ann), ("seconds", json!(600))),
        (
            "ada",
            &of_support,
            asks_at(&of_support),
            ("role", json!("editor")),
        ),
    ] {
        let etag = || async { s.looks(&ada, &of(id), 200).await["etag"].take() };
        let read = etag().await;
        let mut stored: Value = serde_json::from_slice(&s.e.raw(&key).await.value).unwrap();
        stored["asked"][change.0] = change.1;
        s.e.put(&key, stored).await;
        let approve = async |etag: Value, status: u16| {
            let body = json!({"etag": etag});
            s.says(who, (id, "approve"), body, status).await
        };
        let v = approve(read, 409).await;
        assert_eq!(v["error"]["status"], "ABORTED", "{v}");
        approve(json!("none"), 400).await;
        let v = s.looks(&ada, &of(id), 200).await;
        assert_eq!(v["state"], "pending", "{v}");
        let v = approve(etag().await, 200).await;
        assert_eq!(v["state"], "active", "{v}");
    }
    t.s.end().await;
}

/// An approval that others overtake, one after another, asks once whether the approver holds what they give,
/// and is still made: that takes none of the tries that its write has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_of_support_that_is_overtaken_goes_on() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let id = s.supports(on_web("viewer")).await;
    let ada = s.signed("ada").await;
    let of_request = at(&asks_at(&id));
    let mut paused = s.e.store.pause_after_next_get(of_request.clone());
    let overtaken = async {
        for n in 0..3 {
            paused.0.await.unwrap();
            // Whatever is made in the organization's access moves its state key.
            let other = s.supports(on_web("viewer")).await;
            let end = format!("{ASKS}/{other}:cancel");
            s.operators(("POST", &end), json!({}), 200).await;
            let go = paused.1;
            if n == 2 {
                drop(go);
                break;
            }
            paused = s.e.store.pause_after_next_get(of_request.clone());
            drop(go);
        }
    };
    let req = request("POST", &format!("{ALL}/{id}:approve"), &ada, json!({}));
    let both = async { tokio::join!(s.send(req), overtaken) };
    let answered = tokio::time::timeout(std::time::Duration::from_secs(60), both).await;
    let ((status, _, v), ()) = answered.unwrap();
    assert_eq!(status, 200, "{v}");
    assert_eq!(s.approved_at(ON_WEB).await.len(), 1);
    t.s.end().await;
}

/// A request of support without an answer is over after its four days, and an access after its time, for the
/// operators as for the customer; it is neither approved nor revoked then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_support_asked_for_ends_by_its_times() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    let form = &time::format_description::well_known::Rfc3339;
    let ago = |hours: i64| {
        let at = now() - time::Duration::hours(hours);
        json!(at.format(form).unwrap())
    };
    let four_days = 4 * 24;
    for (since, state, status) in [(four_days - 1, "pending", 200), (four_days, "ended", 400)] {
        let id = s.supports(on_web("viewer")).await;
        let mut stored = s.stored_support(&id).await;
        stored["request_time"] = ago(since);
        stored["answer_by"] = ago(since - four_days);
        s.e.put(&asks_at(&id), stored).await;
        let one = format!("{ASKS}/{id}");
        let read = s.operators(("GET", &one), json!(null), 200).await;
        assert_eq!(read["state"], state, "{read}");
        let seen = s.looks(&ada, &of(&id), 200).await;
        assert_eq!(seen["ended"], read["ended"]);
        if state == "ended" {
            assert_eq!(read["ended"]["cause"], "unanswered");
        }
        s.says("ada", (&id, "approve"), json!({}), status).await;
        if status == 200 {
            s.says("ada", (&id, "revoke"), json!({}), 200).await;
        }
    }

    // As if it had been approved two hours ago, for one: the request and its role binding.
    let id = s.supports(on_web("viewer")).await;
    let given = s.says("ada", (&id, "approve"), json!({}), 200).await;
    let one = format!("{ASKS}/{id}");
    let read = s.operators(("GET", &one), json!(null), 200).await;
    assert_eq!(read["state"], "active");
    let mut stored = s.stored_support(&id).await;
    let (began, end) = (ago(2), ago(1));
    let end = {
        let began = time::OffsetDateTime::parse(began.as_str().unwrap(), form).unwrap();
        let exact = began + time::Duration::HOUR;
        assert!(time::OffsetDateTime::parse(end.as_str().unwrap(), form).unwrap() >= exact);
        json!(exact.format(form).unwrap())
    };
    stored["request_time"] = ago(3);
    stored["approved"]["time"] = began.clone();
    stored["approved"]["until"] = end.clone();
    s.e.put(&asks_at(&id), stored).await;
    let on = text(&given, "/approved/binding");
    let on = format!("iam/orgs/acme/projects/web/bindings/{on}");
    let mut binding: Value = serde_json::from_slice(&s.e.raw(&on).await.value).unwrap();
    binding["create_time"] = began;
    let until = torngat_iam::Formula::until(
        time::OffsetDateTime::parse(end.as_str().unwrap(), form).unwrap(),
    );
    binding["condition"]["formula"] = json!(until.unwrap());
    s.e.put(&on, binding).await;
    let read = s.operators(("GET", &one), json!(null), 200).await;
    assert_eq!(read["state"], "ended");
    assert_eq!(read["ended"]["cause"], "expired");
    assert_eq!(read["ended"]["time"], read["approved"]["until"]);
    assert_refused(s, ("GET", NETWORKS), json!(null)).await;
    s.says("ada", (&id, "revoke"), json!({}), 400).await;
    let end = format!("{one}:revoke");
    s.operators(("POST", &end), json!({}), 400).await;
    t.s.end().await;
}

/// The oldest of support's requests that are over go as others are made, until as many are left as are kept;
/// a member's do not count among them, and none of those goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_oldest_requests_of_support_that_are_over_go() {
    let s = SignedIn::new().await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let made = s.wants(&s.signed("ann").await, asked(&by), 200).await;
    let mut of_ann = s.stored_request(text(&made, "/uid")).await;
    let id = s.supports(on_web("viewer")).await;
    let mut late = s.stored_support(&id).await;
    for one in [&mut of_ann, &mut late] {
        one["request_time"] = json!("2026-01-01T00:00:00Z");
        one["answer_by"] = json!("2026-01-05T00:00:00Z");
    }
    for n in 1..=3 {
        s.put_request(&of_ann, n, "zoe").await;
    }
    for n in 1..=522 {
        let old = Uuid::from_u128(n);
        late["uid"] = json!(old);
        s.e.put(&asks_at(&old.to_string()), late.clone()).await;
    }
    let members = s.stored_requests().await;
    assert_eq!(s.all_of_support().await, 523);
    for left in [516, 515, 516] {
        s.supports(on_web("viewer")).await;
        assert_eq!(s.all_of_support().await, left);
    }
    let oldest = |n: u128| asks_at(&Uuid::from_u128(n).to_string());
    for (n, is_left) in [(1, false), (10, false), (11, true)] {
        let there = s.e.store.get(&at(&oldest(n))).await.unwrap();
        assert_eq!(there.is_some(), is_left, "{n}");
    }
    assert_eq!(s.stored_requests().await, members);
    s.end().await;
}

/// What the notice says of `editor` is what the role has that `viewer` has not: each kind of thing that it
/// deletes, makes or changes, the console and the uploads.
#[test]
fn the_editor_s_words_name_deletes() {
    let catalogue = torngat_iam::Catalogue::predefined();
    let of = |name: &str| {
        let mut roles = catalogue.roles().iter();
        let role = roles.find(|r| r.name.as_str() == name).unwrap();
        role.permissions.clone()
    };
    let more: Vec<_> = of("editor").difference(&of("viewer")).copied().collect();
    let (_, stay) = SUPPORT_EDITOR_NOTICE.split_once("It also ").unwrap();
    let mut deletes = 0;
    for name in more.iter().map(|p| p.name()) {
        let mut parts = name.rsplit('.');
        let (verb, what) = (parts.next().unwrap(), parts.next().unwrap());
        if verb == "delete" {
            deletes += 1;
            assert!(SUPPORT_EDITOR_NOTICE.contains(what), "{name}");
        }
        if ["create", "update"].contains(&verb) {
            assert!(stay.contains(what), "{name}");
        }
    }
    assert!(deletes >= 4);
    let names: Vec<_> = more.iter().map(|p| p.name()).collect();
    for (permission, words) in [
        ("compute.instances.openConsole", "open the consoles"),
        (
            "compute.instances.readConsoleOutput",
            "read what they print",
        ),
        ("compute.images.create", "upload images"),
    ] {
        assert!(names.contains(&permission), "{permission}");
        assert!(SUPPORT_EDITOR_NOTICE.contains(words), "{words}");
    }
}

/// What is told of the platform's support is what its own request gets, before and after an approval: with the
/// role binding of the approval, and with the roles alone that an organization can approve.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_told_of_support_is_what_its_own_request_gets() {
    let t = Timed::new().await;
    let s = &t.s;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    let as_own = async |method: &str| {
        let (permission, uri) = match method {
            "GET" => (LIST, NETWORKS),
            _ => (CREATE, NEW_NETWORK),
        };
        let (status, v) = by_key(s, (method, uri), network()).await;
        let want = match status {
            200 | 409 => "allowed",
            403 => "denied",
            other => unreachable!("{other}: {v}"),
        };
        let body = question(json!({"kind": "platform_support"}), permission, &web());
        let told = s.has(&ada, ("POST", WHY), body, 200).await;
        assert_eq!(told["access"], want, "{method}: {status} {v}, {told}");
        assert_eq!(told["principal"]["belongs"], true);
        told
    };
    let told = as_own("GET").await;
    assert_eq!(told["access"], "denied");
    assert_eq!(told["roles"], json!(["viewer", "editor"]));
    assert_eq!(as_own("POST").await["roles"], json!(["editor"]));
    let id = s.supports(on_web("viewer")).await;
    s.says("ada", (&id, "approve"), json!({}), 200).await;
    let told = as_own("GET").await;
    assert_eq!(told["access"], "allowed");
    assert_eq!(effects(&told), [("viewer", "gives")]);
    let told = as_own("POST").await;
    assert_eq!(told["access"], "denied");
    assert_eq!(told["roles"], json!(["editor"]));
    s.says("ada", (&id, "revoke"), json!({}), 200).await;
    assert_eq!(as_own("GET").await["access"], "denied");
    t.s.end().await;
}
