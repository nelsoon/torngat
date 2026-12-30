//! The requests for a role for a time ([`crate::access_requests`]), by people who signed in: the record of
//! one says who asked, so nobody who only acts as somebody in a test can make one.

use torngat_api::access::{MAX_OPEN_ACCESS_REQUESTS, MAX_OPEN_ACCESS_REQUESTS_OF_ONE};
use torngat_api::view::samples::{ACCESS_REQUEST_SHOWN, paths};

use super::*;

mod approvals;
mod support;
mod support_asks;

const ELIGIBLE: &str = "/v1/orgs/acme/eligibilities";
const ALL: &str = "/v1/orgs/acme/accessRequests";

fn of(id: &str) -> String {
    format!("{ALL}/{id}")
}

fn cancel_of(id: &str) -> String {
    format!("{ALL}/{id}:cancel")
}

fn stored_at(id: &str) -> String {
    format!("iam/orgs/acme/requests/{id}")
}

fn eligible_at(id: &str) -> String {
    format!("iam/orgs/acme/eligible/{id}")
}

fn text<'a>(v: &'a Value, at: &str) -> &'a str {
    v.pointer(at).and_then(Value::as_str).unwrap_or_default()
}

fn named(kind: &str, id: &str) -> Value {
    json!({"kind": kind, "provider": "idp", "id": id})
}

/// `id` as a record has them.
fn person(id: &str) -> Value {
    json!({"kind": "user", "provider": "idp", "provider_uid": IDP, "id": id})
}

/// A request by the eligibility `by`.
fn asked(by: &str) -> Value {
    json!({"eligibility": by, "reason": "the disk of web is full"})
}

impl SignedIn {
    /// The id of an eligibility for `role` on `on`, for `who`, for an hour at most, which `bob` approves.
    async fn eligible(&self, on: &Scope, role: &str, who: Value) -> String {
        let body = json!({"node": node(on), "spec": {
            "role": role, "principal": who, "max_seconds": 3600,
            "approvers": [named("user", "bob")],
        }});
        let made = self.e.done("POST", ELIGIBLE, body).await;
        text(&made, "/metadata/uid").to_owned()
    }

    /// The text of a session of `id`, who is in no group.
    async fn alone(&self, id: &str) -> String {
        let claims = json!({"sub": id, "groups": []});
        self.exchanged(&self.token_with(claims)).await
    }

    /// The answer to `method` on `uri` by the session `by`, which has this status.
    async fn has(&self, by: &str, (method, uri): (&str, &str), body: Value, status: u16) -> Value {
        let (got, _, v) = self.send(request(method, uri, by, body)).await;
        assert_eq!(got, status, "{method} {uri}: {v}");
        v
    }

    async fn wants(&self, by: &str, body: Value, status: u16) -> Value {
        self.has(by, ("POST", ALL), body, status).await
    }

    async fn looks(&self, by: &str, uri: &str, status: u16) -> Value {
        self.has(by, ("GET", uri), json!(null), status).await
    }

    async fn cancels(&self, by: &str, id: &str, status: u16) -> Value {
        self.has(by, ("POST", &cancel_of(id)), json!({}), status)
            .await
    }

    async fn stored_requests(&self) -> Vec<String> {
        let prefix = given_on(&org(), "requests").unwrap();
        let rows = self.e.store.list(&prefix, None, 1000).await.unwrap();
        let id = |key: &Key| crate::handlers::last_segment(key).to_owned();
        rows.iter().map(|(key, _)| id(key)).collect()
    }

    async fn stored_request(&self, id: &str) -> Value {
        serde_json::from_slice(&self.e.raw(&stored_at(id)).await.value).unwrap()
    }

    /// Stores `record` as the `n`th there ever was, asked for by `who`.
    async fn put_request(&self, record: &Value, n: u128, who: &str) {
        let mut one = record.clone();
        one["uid"] = json!(Uuid::from_u128(n));
        one["asker"]["id"] = json!(who);
        let at = stored_at(&Uuid::from_u128(n).to_string());
        self.e.put(&at, one).await;
    }
}

/// Only whom an eligibility names as who may ask asks by it, themself or by a group that their session
/// states, and the request is theirs, never the group's. An approver of it, an administrator, the
/// operator's key and anybody else is told one thing, whether there is such an eligibility or not. What is
/// asked is the eligibility's: its role, its place and its time. It gives nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_eligible_ask() {
    let s = SignedIn::new().await;
    let to_ann = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let to_group = s.eligible(&web(), "editor", named("group", "dev")).await;
    s.e.put(&eligible_at("damaged"), json!({})).await;
    s.e.grant(&org(), "admin", "ada").await;
    let ann = s.alone("ann").await;

    let mut whole = asked(&to_ann);
    whole["reference"] = json!("ticket 1");
    let before = s.e.state(&org()).await;
    let made = s.wants(&ann, whole, 200).await;
    let after = s.e.state(&org()).await;
    assert_eq!(after.value, before.value);
    assert!(after.revision > before.revision);
    assert_eq!(made["state"], "pending");
    assert_eq!(made["kind"], "member");
    assert_eq!(made["asker"], person("ann"));
    assert_eq!(made["eligibility"], json!(to_ann));
    assert_eq!(made["reason"], "the disk of web is full");
    assert_eq!(made["reference"], "ticket 1");
    let want = json!({
        "role": "viewer", "node": node(&org()), "node_uid": uid(&s.e.store, &org()).await,
        "seconds": 3600,
    });
    assert_eq!(made["asked"], want);
    let known: BTreeSet<_> = ACCESS_REQUEST_SHOWN.iter().map(|p| (*p).into()).collect();
    assert!(paths(&made).is_subset(&known), "{made}");
    let id = text(&made, "/uid").to_owned();
    assert_eq!(s.looks(&ann, &of(&id), 200).await, made);
    let at = |field: &str| {
        let form = &time::format_description::well_known::Rfc3339;
        time::OffsetDateTime::parse(text(&made, field), form).unwrap()
    };
    assert_eq!(
        at("/answer_by") - at("/request_time"),
        time::Duration::DAY,
        "one reading of the clock"
    );
    assert_eq!(s.get(NETWORKS, &ann).await.0, 403);

    // Of the group, the person.
    let dora = s.signed("dora").await;
    let made = s.wants(&dora, asked(&to_group), 200).await;
    assert_eq!(made["asker"], person("dora"));
    assert_eq!(s.get(NETWORKS, &dora).await.0, 403);

    let none = Uuid::now_v7().to_string();
    let refused = s.wants(&ann, asked(&none), 403).await;
    assert_eq!(refused["error"]["status"], "PERMISSION_DENIED");
    // `ann` states no group now, and `ada` administers.
    assert_eq!(s.wants(&ann, asked(&to_group), 403).await, refused);
    for id in ["bob", "ada", "x"] {
        let by = s.alone(id).await;
        for eligibility in [&to_ann, &to_group, &none] {
            assert_eq!(s.wants(&by, asked(eligibility), 403).await, refused, "{id}");
        }
    }
    let (status, _, by_key) =
        s.e.call(Roles::default(), "POST", ALL, asked(&to_ann))
            .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{by_key}");
    assert_eq!(serde_json::from_str::<Value>(&by_key).unwrap(), refused);
    assert_eq!(s.stored_requests().await.len(), 2);
    s.end().await;
}

/// What is asked is in the eligibility's place and no longer than it allows; for a project of it, with the
/// uid that the project has now. Anything else is refused, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_more_is_asked_than_the_eligibility_allows() {
    let s = SignedIn::new().await;
    testing::write_project(&s.e.store, "acme", "db").await;
    testing::write_project(&s.e.store, "beta", "web").await;
    let on_org = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let on_web = s.eligible(&web(), "viewer", named("user", "ann")).await;
    let ann = s.signed("ann").await;
    let project =
        |org: &str, project: &str| json!({"kind": "project", "org": org, "project": project});
    let folder = json!({"kind": "folder", "org": "acme", "folder": "eng"});
    let on = |by: &str, node: Value| {
        let mut body = asked(by);
        body["node"] = node;
        body
    };
    let with = |field: &str, to: Value| {
        let mut body = asked(&on_org);
        body[field] = to;
        body
    };
    for (body, status, says) in [
        (with("seconds", json!(3601)), 400, "allows 3600 at most"),
        (with("seconds", json!(299)), 400, "300 to 86400 seconds"),
        (with("reason", json!(" ")), 400, "reason"),
        (with("reference", json!("x".repeat(65))), 400, "reference"),
        (on(&on_org, folder.clone()), 404, "folders/eng not found"),
        (on(&on_web, folder), 400, "nor a project"),
        (on(&on_org, project("beta", "web")), 400, "nor a project"),
        (on(&on_org, project("acme", "none")), 404, "none not found"),
        (on(&on_web, project("acme", "db")), 400, "nor a project"),
        (on(&on_web, json!(node(&org()))), 400, "nor a project"),
    ] {
        let v = s.wants(&ann, body, status).await;
        assert!(text(&v, "/error/message").contains(says), "{says}: {v}");
    }
    assert_eq!(s.stored_requests().await.len(), 0);

    let mut less = on(&on_org, project("acme", "web"));
    less["seconds"] = json!(300);
    let made = s.wants(&ann, less, 200).await;
    assert_eq!(made["asked"]["node"], json!(node(&web())));
    let there = uid(&s.e.store, &web()).await;
    assert_eq!(made["asked"]["node_uid"], json!(there));
    assert_eq!(made["asked"]["seconds"], 300);
    s.wants(&ann, on(&on_web, project("acme", "web")), 200)
        .await;
    s.end().await;
}

/// By an eligibility that does not count any more nobody asks, and why is said to whom it names: its role
/// is another, or its project was made again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_asks_by_an_eligibility_that_does_not_count() {
    let s = SignedIn::new().await;
    s.e.role("reader", 41, &["network.networks.list"]).await;
    let body = json!({"node": node(&web()), "spec": {
        "role": "reader", "role_owner": "organization", "principal": named("user", "ann"),
        "max_seconds": 3600, "approvers": [named("user", "bob")],
    }});
    let made = s.e.done("POST", ELIGIBLE, body).await;
    let by = text(&made, "/metadata/uid");
    let ann = s.signed("ann").await;
    let made = s.wants(&ann, asked(by), 200).await;
    assert_eq!(made["asked"]["role_uid"], json!(Uuid::from_u128(41)));

    let was = s.e.raw(&eligible_at(by)).await.value;
    let mut other: Value = serde_json::from_slice(&was).unwrap();
    other["node_uid"] = json!(Uuid::from_u128(75));
    s.e.put(&eligible_at(by), other).await;
    let v = s.wants(&ann, asked(by), 400).await;
    let said = text(&v, "/error/message");
    assert!(said.contains("another_incarnation"), "{v}");
    s.e.put_raw(&eligible_at(by), was).await;
    s.e.role("reader", 42, &["network.networks.list"]).await;
    let v = s.wants(&ann, asked(by), 400).await;
    assert!(text(&v, "/error/message").contains("role_replaced"), "{v}");
    assert_eq!(s.stored_requests().await.len(), 1);
    s.end().await;
}

/// Who asked and the approvers of its eligibility read a request without a permission, an auditor reads all
/// of them, and nobody else learns that there is one: not by a list, a page or its token either. One that
/// cannot be read concerns nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whom_a_request_concerns_reads_it() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "auditor", "aud").await;
    let mut others = s.eligible(&web(), "viewer", named("user", "zoe")).await;
    // Approved by somebody else.
    let mut stored: Value =
        serde_json::from_slice(&s.e.raw(&eligible_at(&others)).await.value).unwrap();
    stored["spec"]["approvers"][0]["id"] = json!("carl");
    s.e.put(&eligible_at(&others), stored).await;
    let hers = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let (ann, zoe) = (s.signed("ann").await, s.signed("zoe").await);
    let first = s.wants(&zoe, asked(&others), 200).await;
    let mine = s.wants(&ann, asked(&hers), 200).await;
    let last = s.wants(&zoe, asked(&others), 200).await;
    others = text(&first, "/uid").to_owned();
    s.e.put(
        &stored_at("zz-damaged"),
        json!({"v": 7, "text": "secret-text"}),
    )
    .await;
    let own = of(text(&mine, "/uid"));
    let none = of(&Uuid::now_v7().to_string());

    for (who, sees) in [
        ("ann", vec![&mine]),
        ("bob", vec![&mine]),
        ("zoe", vec![&first, &last]),
        ("carl", vec![&first, &last]),
        ("x", vec![]),
    ] {
        let by = s.signed(who).await;
        assert_eq!(s.looks(&by, ALL, 200).await, json!({ "items": sees }));
        let refused = s.looks(&by, &none, 403).await;
        for one in [&first, &mine, &last] {
            let uri = of(text(one, "/uid"));
            if sees.contains(&one) {
                assert_eq!(s.looks(&by, &uri, 200).await, *one);
            } else {
                assert_eq!(s.looks(&by, &uri, 403).await, refused, "{who}");
            }
        }
        assert_eq!(s.looks(&by, &of("zz-damaged"), 403).await, refused);
    }
    // Hers alone is on the page, and nothing says that another follows.
    let page = s.looks(&ann, &format!("{ALL}?page_size=1"), 200).await;
    assert_eq!(page, json!({"items": [mine]}));
    let page = s.looks(&zoe, &format!("{ALL}?page_size=1"), 200).await;
    assert_eq!(page, json!({"items": [first], "next_page_token": others}));

    let aud = s.signed("aud").await;
    let damaged = s.looks(&aud, &of("zz-damaged"), 200).await;
    let fields: BTreeSet<_> = damaged.as_object().unwrap().keys().cloned().collect();
    assert_eq!(fields, ["etag", "state", "uid"].map(String::from).into());
    assert_eq!(damaged["state"], "unreadable");
    let all = s.looks(&aud, ALL, 200).await;
    assert_eq!(all, json!({"items": [first, mine, last, damaged]}));
    assert_eq!(s.looks(&aud, &own, 200).await, mine);
    s.looks(&aud, &none, 404).await;
    // The eligibility is gone: who asked still reads it, and who approved by it does not.
    let gone = format!("{ELIGIBLE}/{hers}");
    s.e.done("DELETE", &gone, json!({})).await;
    s.looks(&ann, &own, 200).await;
    s.looks(&s.signed("bob").await, &own, 403).await;
    s.end().await;
}

/// Who asked takes a request back, an approver of its eligibility ends it too, and whoever has the
/// permission any, one that cannot be read as well, which goes away. Nobody else does, nor is told that it
/// is there. It ends once, and says who did it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_cancelled_by_whom_it_concerns() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ada").await;
    s.e.grant(&org(), "auditor", "aud").await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let ann = s.signed("ann").await;
    for who in ["ann", "bob", "ada"] {
        let made = s.wants(&ann, asked(&by), 200).await;
        let id = text(&made, "/uid");
        let refused = s.cancels(&s.signed("x").await, id, 403).await;
        assert_eq!(s.cancels(&s.signed("x").await, "none", 403).await, refused);
        assert_eq!(s.cancels(&s.signed("aud").await, id, 403).await, refused);
        let session = s.signed(who).await;
        let ended = s.cancels(&session, id, 200).await;
        assert_eq!(ended["state"], "ended");
        assert_eq!(ended["ended"]["cause"], "cancelled");
        assert_eq!(ended["ended"]["who"], person(who));
        assert!(text(&ended, "/ended/by").contains(who), "{ended}");
        assert_eq!(ended["asked"], made["asked"]);
        assert_ne!(ended["etag"], made["etag"]);
        assert_eq!(s.looks(&ann, &of(id), 200).await, ended);
        let again = s.cancels(&session, id, 400).await;
        assert_eq!(again["error"]["status"], "FAILED_PRECONDITION");
        assert_eq!(s.looks(&ann, &of(id), 200).await, ended);
    }
    // By the operator: that is all that the customer is told, and the record says which key.
    let made = s.wants(&ann, asked(&by), 200).await;
    let id = text(&made, "/uid");
    let ended = s.e.done("POST", &cancel_of(id), json!({})).await;
    assert_eq!(ended["ended"]["who"], json!({"kind": "platform"}));
    assert_eq!(ended["ended"]["by"], "platform");
    let stored = s.stored_request(id).await;
    assert_eq!(stored["ended"]["who"]["kind"], "admin_key");

    s.e.put(&stored_at("damaged"), json!({"v": 7})).await;
    s.cancels(&ann, "damaged", 403).await;
    let ada = s.signed("ada").await;
    let gone = s.cancels(&ada, "damaged", 200).await;
    assert_eq!(gone["state"], "unreadable");
    s.cancels(&ada, "damaged", 404).await;
    assert_eq!(s.stored_requests().await.len(), 4);
    s.end().await;
}

/// While the organization is suspended nobody asks, whoever is named, and a request is still ended, by who
/// asked and by who has the permission. A suspension of a project alone refuses what is asked for on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_cancelled_past_a_suspension_and_none_is_made() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ada").await;
    let on_org = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let on_web = s.eligible(&web(), "viewer", named("user", "ann")).await;
    let (ann, ada) = (s.signed("ann").await, s.signed("ada").await);
    let ids = [
        s.wants(&ann, asked(&on_org), 200).await,
        s.wants(&ann, asked(&on_org), 200).await,
    ];
    let suspension = s.e.suspension_to(&org(), "changes").await;
    for by in [&ann, &ada] {
        let refused = s.wants(by, asked(&on_org), 403).await;
        assert_eq!(*reason(&refused), "SUSPENDED");
    }
    // By the gate, before the body is read.
    let refused = s.wants(&ann, json!({}), 403).await;
    assert_eq!(*reason(&refused), "SUSPENDED");
    for (by, made) in [&ann, &ada].into_iter().zip(&ids) {
        s.looks(by, &of(text(made, "/uid")), 200).await;
        s.cancels(by, text(made, "/uid"), 200).await;
    }
    s.e.resume(&suspension).await;

    s.e.suspension_to(&web(), "changes").await;
    let mut there = asked(&on_org);
    there["node"] = json!(node(&web()));
    for body in [asked(&on_web), there] {
        let refused = s.wants(&ann, body, 403).await;
        assert_eq!(*reason(&refused), "SUSPENDED");
    }
    s.wants(&ann, asked(&on_org), 200).await;
    s.end().await;
}

/// A suspension made after the gate let the request in, of the organization or of the project that it is for,
/// refuses it all the same; so does the delete of the eligibility. Nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_racing_a_suspension_is_not_made() {
    for suspended in [Some(org()), Some(web()), None] {
        let s = SignedIn::new().await;
        let by = s.eligible(&web(), "viewer", named("user", "ann")).await;
        let ann = s.signed("ann").await;
        let one = format!("{ELIGIBLE}/{by}");
        // What the request asks for last before it is overtaken: whether it is suspended, or the eligibility.
        let asks_for = match &suspended {
            Some(of) => crate::tenancy::delete::suspension_key(of).unwrap(),
            None => at(&eligible_at(&by)),
        };
        let (reached, go) = s.e.store.pause_after_next_get(asks_for);
        let overtaken = async {
            reached.await.unwrap();
            match &suspended {
                Some(of) => {
                    s.e.suspension_to(of, "changes").await;
                }
                None => {
                    s.e.done("DELETE", &one, json!({})).await;
                }
            }
            drop(go);
        };
        let req = request("POST", ALL, &ann, asked(&by));
        let ((status, _, v), ()) = tokio::join!(s.send(req), overtaken);
        assert_eq!(status, 403, "{suspended:?}: {v}");
        if suspended.is_some() {
            assert_eq!(*reason(&v), "SUSPENDED", "{v}");
        }
        assert_eq!(s.stored_requests().await.len(), 0);
        s.end().await;
    }
}

/// An organization has no more open requests than it can, one that cannot be read counted, and a person no
/// more than theirs; those that are over, by somebody or by their time, count for neither. Of two that
/// would be the last, made at once, one is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_number_of_open_requests_is_exact() {
    let s = SignedIn::new().await;
    let by = s.eligible(&org(), "viewer", named("group", "dev")).await;
    let ann = s.signed("ann").await;
    let mut made = Vec::new();
    for _ in 0..MAX_OPEN_ACCESS_REQUESTS_OF_ONE {
        made.push(s.wants(&ann, asked(&by), 200).await);
    }
    let full = s.wants(&ann, asked(&by), 400).await;
    assert!(text(&full, "/error/message").contains("you have 4"));
    // Over by its time alone, which nobody wrote.
    let id = text(&made[0], "/uid").to_owned();
    let mut late = s.stored_request(&id).await;
    let record = late.clone();
    late["request_time"] = json!("2026-01-01T00:00:00Z");
    late["answer_by"] = json!("2026-01-02T00:00:00Z");
    s.e.put(&stored_at(&id), late.clone()).await;
    let over = s.looks(&ann, &of(&id), 200).await;
    assert_eq!(over["state"], "ended");
    let ended = json!({"cause": "unanswered", "time": "2026-01-02T00:00:00Z"});
    assert_eq!(over["ended"], ended);
    s.cancels(&ann, &id, 400).await;
    s.wants(&ann, asked(&by), 200).await;
    s.wants(&ann, asked(&by), 400).await;

    // Four are hers.
    s.e.put(&stored_at("damaged"), json!({})).await;
    let others = u128::try_from(MAX_OPEN_ACCESS_REQUESTS).unwrap() - 4 - 1;
    for n in 1..others {
        s.put_request(&record, n, "zoe").await;
        // As many are over.
        s.put_request(&late, 1000 + n, "bob").await;
    }
    let (bob, dora) = (s.signed("bob").await, s.signed("dora").await);
    let (first, second) = tokio::join!(
        s.send(request("POST", ALL, &bob, asked(&by))),
        s.send(request("POST", ALL, &dora, asked(&by))),
    );
    let mut told = [first.0.as_u16(), second.0.as_u16()];
    told.sort_unstable();
    assert_eq!(told, [200, 400], "{} {}", first.2, second.2);
    let full = s.wants(&dora, asked(&by), 400).await;
    assert!(text(&full, "/error/message").contains("orgs/acme has 64"));
    s.e.done("POST", &cancel_of("damaged"), json!({})).await;
    s.wants(&dora, asked(&by), 200).await;
    s.end().await;
}

/// The oldest that are over go as others are made, eight at a time at most, until as many are left as are
/// kept; none that is open does, however old it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_oldest_requests_that_are_over_go() {
    let s = SignedIn::new().await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let ann = s.signed("ann").await;
    let made = s.wants(&ann, asked(&by), 200).await;
    let open = s.stored_request(text(&made, "/uid")).await;
    let mut late = open.clone();
    late["request_time"] = json!("2026-01-01T00:00:00Z");
    late["answer_by"] = json!("2026-01-02T00:00:00Z");
    s.put_request(&open, 1, "zoe").await;
    for n in 2..=523 {
        s.put_request(&late, n, "zoe").await;
    }
    let mut kept = s.stored_requests().await;
    assert_eq!(kept.len(), 524);
    for goes in [8, 2, 0] {
        let made = s.wants(&ann, asked(&by), 200).await;
        kept.drain(1..=goes);
        kept.push(text(&made, "/uid").to_owned());
        assert_eq!(s.stored_requests().await, kept, "{goes}");
    }
    s.end().await;
}

/// One that was approved goes only when no other is left: nobody drives what they had out of the list by
/// asking and cancelling.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_was_approved_is_kept_longest() {
    let s = SignedIn::new().await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let ann = s.signed("ann").await;
    let made = s.wants(&ann, asked(&by), 200).await;
    let mut late = s.stored_request(text(&made, "/uid")).await;
    late["request_time"] = json!("2026-01-01T00:00:00Z");
    late["answer_by"] = json!("2026-01-02T00:00:00Z");
    let mut given = late.clone();
    given["approved"] = json!({
        "by": "bob", "who": person("bob"), "time": "2026-01-01T01:00:00Z",
        "role": given["asked"]["role"], "node": given["asked"]["node"],
        "node_uid": given["asked"]["node_uid"], "seconds": 3600,
        "until": "2026-01-01T02:00:00Z", "binding": Uuid::from_u128(9),
    });
    // The third and the fourth were not approved.
    for n in 1..=514 {
        let one = if [3, 4].contains(&n) { &late } else { &given };
        s.put_request(one, n, "zoe").await;
    }
    let mut kept = s.stored_requests().await;
    assert_eq!(kept.len(), 515);
    for (more, goes) in [([].as_slice(), 2..4), (&[515, 516], 0..2)] {
        for n in more {
            s.put_request(&given, *n, "zoe").await;
        }
        let made = s.wants(&ann, asked(&by), 200).await;
        kept.drain(goes);
        // Those that are open have the newest ids.
        let open = kept.partition_point(|id| id.starts_with("00000000-"));
        let more = more.iter().map(|n| Uuid::from_u128(*n).to_string());
        kept.splice(open..open, more);
        kept.push(text(&made, "/uid").to_owned());
        assert_eq!(s.stored_requests().await, kept);
    }
    s.end().await;
}

/// No eligibility names a service account, so it asks for nothing, also with the role `admin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_asks_for_no_role() {
    let s = SignedIn::with_app().await;
    let by = s.eligible(&org(), "viewer", named("user", "ann")).await;
    let admin = super::super::accounts::acme_s("admin", "app");
    s.e.done("POST", "/v1/orgs/acme/roleBindings", admin).await;
    let (status, _, v) = s.send(super::account::by(1, "POST", ALL, asked(&by))).await;
    assert_eq!(
        (status, &v["error"]["status"]),
        (StatusCode::FORBIDDEN, &json!("PERMISSION_DENIED"))
    );
    assert_eq!(s.stored_requests().await.len(), 0);
    s.end().await;
}
