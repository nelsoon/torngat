//! The routes of what an organization says of others ([`crate::external`]).

use torngat_api::external::{MAX_INBOUND, MAX_OUTBOUND};
use torngat_store::{MAX_OPERATIONS, Operation};

use super::custom_routes::refused;
use super::suspension::LEVELS;
use super::*;
use crate::tenancy::race_tests::{Meanwhile, change_state};

const ALL: &str = "/v1/orgs/acme/externalOrganizations";
/// What `acme` says of `partner`, and the other way round.
const OURS: &str = "/v1/orgs/acme/externalOrganizations/partner";
const THEIRS: &str = "/v1/orgs/partner/externalOrganizations/acme";
const OURS_KEY: &str = "iam/orgs/acme/outside/partner";
const THEIRS_KEY: &str = "iam/orgs/partner/outside/acme";
const ACME_STATE: &str = "tenancy/state/organizations/acme";

fn says(inbound_access: bool, outbound_access: bool) -> Value {
    json!({"inbound_access": inbound_access, "outbound_access": outbound_access})
}

fn partner() -> Scope {
    Scope::Organization {
        org: Name::new("partner").unwrap(),
    }
}

/// A record as it is stored under the name `other`.
fn record(other: &str, inbound_access: bool, outbound_access: bool) -> Value {
    json!({
        "v": 1, "organization": other, "lets_in": inbound_access, "lets_out": outbound_access,
        "update_time": "2026-12-26T00:00:00Z", "updated_by": "key:a",
    })
}

impl Env {
    /// With the organization `partner` too.
    async fn with_partner() -> Self {
        let e = Self::new().await;
        testing::write_project(&e.store, "partner", "site").await;
        e
    }

    /// The states that `uri` answers, in and out.
    async fn states(&self, uri: &str) -> (Value, Value) {
        let v = self.done("GET", uri, json!({})).await;
        (v["inbound_state"].clone(), v["outbound_state"].clone())
    }
}

/// Both say their half, and each reads whether the other does. Each half is changed and ended by its
/// own side alone. Who said it is stored and not shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_organizations_agree() {
    let e = Env::with_partner().await;
    e.grant(&org(), "admin", "ada").await;
    let ada = async |method, uri: &str, body| {
        let (status, v) = e.says(e.user("ada"), (method, uri, body)).await;
        assert_eq!(status, StatusCode::OK, "{method} {uri}: {v}");
        v
    };
    let made = ada("PUT", OURS, says(true, false)).await;
    let fields: Vec<_> = made.as_object().unwrap().keys().collect();
    let shown = [
        "etag",
        "inbound_access",
        "inbound_state",
        "name",
        "outbound_access",
        "update_time",
    ];
    assert_eq!(fields, shown);
    assert_eq!(made["name"], "partner");
    assert_eq!(made["inbound_state"], "waiting");
    let stored = String::from_utf8(e.raw(OURS_KEY).await.value).unwrap();
    assert!(stored.contains("\"updated_by\""), "{stored}");
    assert_eq!(ada("GET", OURS, json!({})).await, made);
    assert_eq!(ada("GET", ALL, json!({})).await, json!({"items": [made]}));

    // The other way round is another agreement.
    let theirs = e.done("PUT", THEIRS, says(true, false)).await;
    assert_eq!(theirs["inbound_state"], "waiting");
    assert_eq!(e.states(OURS).await, (json!("waiting"), Value::Null));
    let theirs = e.done("PUT", THEIRS, says(true, true)).await;
    assert_eq!(
        (&theirs["inbound_state"], &theirs["outbound_state"]),
        (&json!("waiting"), &json!("agreed"))
    );
    assert_eq!(e.states(OURS).await, (json!("agreed"), Value::Null));
    ada("PUT", OURS, says(false, true)).await;
    assert_eq!(e.states(OURS).await, (Value::Null, json!("agreed")));
    assert_eq!(
        e.states(THEIRS).await,
        (json!("agreed"), json!("waiting")),
        "what acme does not say any more"
    );

    assert_eq!(ada("DELETE", OURS, json!({})).await, json!({}));
    assert_eq!(e.states(THEIRS).await, (json!("waiting"), json!("waiting")));
    assert_eq!(ada("GET", ALL, json!({})).await, json!({"items": []}));
    for method in ["GET", "DELETE"] {
        let (status, v) = e.by_key(method, OURS, json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// Of the other organization nothing is said but whether it agrees: the answers are the same whether it
/// says nothing, was never there, is being deleted, was deleted, or has what cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agreement_does_not_tell_whether_the_other_is_there() {
    let e = Env::with_partner().await;
    let waits = json!("waiting");
    let said = async |uri: &str| {
        let mut said = Vec::new();
        for (method, body) in [
            ("PUT", says(true, true)),
            ("GET", json!({})),
            ("DELETE", json!({})),
        ] {
            let (status, mut v) = e.by_key(method, uri, body).await;
            assert_eq!(status, StatusCode::OK, "{method} {uri}: {v}");
            for own in ["name", "etag", "update_time"] {
                v[own] = Value::Null;
            }
            said.push(v);
        }
        assert_eq!(said[0]["inbound_state"], waits, "{uri}");
        assert_eq!(said[0]["outbound_state"], waits, "{uri}");
        said
    };
    let silent = said(OURS).await;
    assert_eq!(
        said("/v1/orgs/acme/externalOrganizations/none").await,
        silent
    );

    // Its record cannot be read, or is another's.
    let was = uid(&e.store, &partner()).await;
    e.put(THEIRS_KEY, record("other", true, true)).await;
    assert_eq!(said(OURS).await, silent);
    e.put(THEIRS_KEY, record("acme", true, true)).await;
    e.done("PUT", OURS, says(true, true)).await;
    let agreed = (json!("agreed"), json!("agreed"));
    assert_eq!(e.states(OURS).await, agreed);
    for gone in [
        Meanwhile::DeleteBegan,
        Meanwhile::Unreadable,
        Meanwhile::Deleted,
    ] {
        change_state(&e.st, &partner(), was, gone).await;
        assert_eq!(said(OURS).await, silent);
    }
    e.store.shutdown().await.unwrap();
}

/// A list has every record in its order, in pages, each with what its organization says: more of them
/// than one read of the others takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agreements_are_listed_in_pages() {
    let e = Env::with_partner().await;
    for i in 0..20 {
        let other = format!("o{i:02}");
        let key = format!("iam/orgs/acme/outside/{other}");
        e.put(&key, record(&other, false, true)).await;
    }
    e.put(OURS_KEY, record("partner", true, false)).await;
    e.put(THEIRS_KEY, record("acme", false, true)).await;
    e.put("iam/orgs/acme/outside/zz", json!({"v": 9})).await;
    let all = e.done("GET", ALL, json!({})).await;
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 22);
    assert!(items[..20].iter().all(|v| v["outbound_state"] == "waiting"));
    assert_eq!(items[20]["inbound_state"], "agreed");
    let broken = items[21].as_object().unwrap();
    assert_eq!(broken["unreadable"], json!(true));
    assert_eq!(
        broken.keys().collect::<Vec<_>>(),
        ["etag", "name", "unreadable"]
    );

    let mut read = Vec::new();
    let mut uri = format!("{ALL}?page_size=9");
    loop {
        let page = e.done("GET", &uri, json!({})).await;
        read.extend(page["items"].as_array().unwrap().iter().cloned());
        let Some(token) = page["next_page_token"].as_str() else {
            break;
        };
        uri = format!("{ALL}?page_size=9&page_token={token}");
    }
    assert_eq!(&read, items);
    e.store.shutdown().await.unwrap();
}

/// Whoever administers the organization says it, an auditor reads it too, and nobody else does either:
/// an administrator of one of its projects neither, nor a role that can be made to hold it. A stranger is
/// told the same whether the organization is there or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_organization_s_administrator_agrees() {
    let e = Env::with_partner().await;
    e.done("PUT", OURS, says(true, false)).await;
    let before = e.raw(OURS_KEY).await;
    for role in ["viewer", "editor", "auditor"] {
        e.grant(&org(), role, role).await;
    }
    e.grant(&web(), "admin", "of-web").await;
    for (who, reads) in [
        ("viewer", 403),
        ("editor", 403),
        ("auditor", 200),
        ("of-web", 403),
        ("nobody", 403),
    ] {
        for uri in [ALL, OURS] {
            assert_eq!(e.status(e.user(who), "GET", uri).await, reads, "{who}");
        }
        for (method, body, needs) in [
            ("PUT", says(true, true), "iam.externalOrganizations.set"),
            ("DELETE", json!({}), "iam.externalOrganizations.delete"),
        ] {
            refused(e.says(e.user(who), (method, OURS, body)).await, 403, needs);
        }
    }
    assert_eq!(e.raw(OURS_KEY).await, before);
    let stranger = As::of(Uuid::from_u128(9), "x");
    let mut said = Vec::new();
    for org in ["acme", "none"] {
        let uri = format!("/v1/orgs/{org}/externalOrganizations/partner");
        let (status, v) = e.says(stranger.clone(), ("GET", &uri, json!({}))).await;
        assert_eq!(status, 403, "{v}");
        said.push(v.to_string().replace(org, ""));
    }
    assert_eq!(said[0], said[1]);
    e.store.shutdown().await.unwrap();
}

/// What cannot be said is refused and nothing is stored: nothing at all, of itself, by or of the
/// platform's own organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agreement_is_with_another_organization() {
    let e = Env::with_partner().await;
    let before = e.store.export().await.unwrap();
    let of = |other: &str| format!("{ALL}/{other}");
    let both = says(true, true);
    for (uri, body, why) in [
        (of("partner"), says(false, false), "delete it instead"),
        (of("acme"), both.clone(), "not its own"),
        (of("system"), both.clone(), "platform's own organization"),
        (of("Partner"), both.clone(), "other organization"),
        (
            of("partner"),
            json!({"inbound_access": true}),
            "not the JSON",
        ),
        (
            of("partner"),
            json!({"inbound_access": true, "outbound_access": true, "why": "x"}),
            "not the JSON",
        ),
    ] {
        refused(e.by_key("PUT", &uri, body).await, 400, why);
    }
    let system = "/v1/orgs/system/externalOrganizations/acme";
    let (status, v) = e.by_key("PUT", system, both).await;
    assert!(status.is_client_error(), "{v}");
    assert_eq!(e.store.export().await.unwrap(), before);
    e.store.shutdown().await.unwrap();
}

/// A change is of what was read: another etag is refused, as is one of what is not there any more. What
/// was read can be sent back, and what the server sets is not changed by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agreement_is_changed_as_it_was_read() {
    let e = Env::with_partner().await;
    let first = e.done("PUT", OURS, says(true, false)).await;
    let mut back = first.clone();
    back["outbound_access"] = json!(true);
    let second = e.done("PUT", OURS, back.clone()).await;
    assert_eq!(second["outbound_access"], json!(true));
    let stored = e.raw(OURS_KEY).await;
    refused(e.by_key("PUT", OURS, back).await, 409, "");
    let mut agreed = second.clone();
    agreed["inbound_state"] = json!("agreed");
    refused(e.by_key("PUT", OURS, agreed).await, 400, "inbound_state");
    let with_etag = |read: &Value| {
        let etag = read["etag"].as_str().unwrap();
        format!("{OURS}?etag={}", etag.replace('"', "%22"))
    };
    let stale = with_etag(&first);
    refused(e.by_key("DELETE", &stale, json!({})).await, 409, "");
    assert_eq!(e.raw(OURS_KEY).await, stored);
    e.done("DELETE", &with_etag(&second), json!({})).await;
    refused(e.by_key("PUT", OURS, second).await, 409, "not there now");

    // What cannot be read is replaced, and deleted.
    e.put(OURS_KEY, json!({"v": 9})).await;
    let read = e.done("GET", OURS, json!({})).await;
    assert_eq!(read["unreadable"], json!(true));
    let mut asked = says(true, false);
    asked["etag"] = read["etag"].clone();
    let made = e.done("PUT", OURS, asked).await;
    assert_eq!(made["inbound_access"], json!(true));
    e.put(OURS_KEY, json!({"v": 9})).await;
    e.done("DELETE", OURS, json!({})).await;
    e.store.shutdown().await.unwrap();
}

/// Each bound is taken and one more is refused; a record that cannot be read counts as both, and one that
/// is changed does not count twice. The one that is refused can still be said the other way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_agreements_of_an_organization_are_bounded() {
    let e = Env::with_partner().await;
    let put = async |other: &str, v: Value| {
        e.put(&format!("iam/orgs/acme/outside/{other}"), v).await;
    };
    put("broken", json!({"v": 9})).await;
    for i in 2..MAX_INBOUND {
        let other = format!("in{i}");
        put(&other, record(&other, true, false)).await;
    }
    let of = |other: &str| format!("{ALL}/{other}");
    e.done("PUT", &of("last"), says(true, false)).await;
    e.done("PUT", &of("last"), says(true, false)).await;
    let full = "lets in the people of 32 others";
    refused(e.by_key("PUT", OURS, says(true, true)).await, 400, full);
    e.done("PUT", OURS, says(false, true)).await;
    refused(e.by_key("PUT", OURS, says(true, true)).await, 400, full);

    // More than one read of the list has.
    let others = (3..MAX_OUTBOUND).map(|i| format!("out{i}"));
    let puts: Vec<_> = others
        .map(|other| Operation::Put {
            key: at(&format!("iam/orgs/acme/outside/{other}")),
            value: record(&other, false, true).to_string().into_bytes(),
        })
        .collect();
    // Beside the state key's.
    for some in puts.chunks(MAX_OPERATIONS - 1) {
        e.moves(&org(), some.to_vec()).await;
    }
    e.done("PUT", &of("last"), says(true, true)).await;
    let full = "lets its people out to 1024 others";
    refused(
        e.by_key("PUT", &of("over"), says(false, true)).await,
        400,
        full,
    );
    e.done("DELETE", &of("broken"), json!({})).await;
    e.done("PUT", &of("over"), says(true, true)).await;
    e.store.shutdown().await.unwrap();
}

/// What is said again as it is is not written: the etag stays, and the state key. Ended and said again it
/// is another revision, on which nothing that rested on the one before can rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agreement_said_again_is_not_written() {
    let e = Env::with_partner().await;
    let first = e.done("PUT", OURS, says(true, false)).await;
    let (record, state) = (e.raw(OURS_KEY).await, e.raw(ACME_STATE).await);
    for body in [says(true, false), first.clone()] {
        assert_eq!(e.done("PUT", OURS, body).await, first);
    }
    assert_eq!(e.raw(OURS_KEY).await, record);
    assert_eq!(e.raw(ACME_STATE).await, state);
    e.done("DELETE", OURS, json!({})).await;
    let again = e.done("PUT", OURS, says(true, false)).await;
    assert_ne!(again["etag"], first["etag"]);
    assert!(e.raw(OURS_KEY).await.revision > record.revision);
    // Said as it was before, with that etag: refused, though it says the same.
    refused(e.by_key("PUT", OURS, first).await, 409, "");
    e.store.shutdown().await.unwrap();
}

/// An organization that is deleted takes what it said with it. Another one's word of it stays, and
/// waits: the name is given to nobody again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_organization_s_agreements_go_with_it() {
    let e = Env::new().await;
    let new = "/v1/platform/organizations?organization_id=partner";
    e.done("POST", new, json!({"spec": {}})).await;
    e.done("PUT", OURS, says(true, true)).await;
    e.done("PUT", THEIRS, says(true, true)).await;
    let agreed = (json!("agreed"), json!("agreed"));
    assert_eq!(e.states(OURS).await, agreed);
    let delete = "/v1/platform/organizations/partner";
    e.done("DELETE", delete, json!({})).await;
    assert!(e.store.get(&at(THEIRS_KEY)).await.unwrap().is_none());
    let waits = (json!("waiting"), json!("waiting"));
    assert_eq!(e.states(OURS).await, waits);
    let listed = e.done("GET", ALL, json!({})).await;
    assert_eq!(listed["items"][0]["inbound_state"], "waiting");
    let (status, v) = e.by_key("POST", new, json!({"spec": {}})).await;
    assert!(status.is_client_error(), "{v}");
    e.store.shutdown().await.unwrap();
}

/// Every write is on the state key that was read first, and moves it: one that comes between is seen, so
/// two at once do not pass a bound, and nothing is written in an organization that is being deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agreement_is_written_on_what_was_read() {
    let e = Env::with_partner().await;
    for i in 1..MAX_INBOUND {
        let other = format!("in{i}");
        let key = format!("iam/orgs/acme/outside/{other}");
        e.put(&key, record(&other, true, false)).await;
    }
    let state = async || e.raw(ACME_STATE).await.revision;
    let before = state().await;
    let (reached, go) = e.store.pause_after_next_get(at(ACME_STATE));
    let meanwhile = async {
        reached.await.unwrap();
        e.done("PUT", &format!("{ALL}/first"), says(true, false))
            .await;
        drop(go);
    };
    let asked = ("PUT", OURS, says(true, false));
    let (status, v) = e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, 400, "{v}");
    assert!(v.contains("32 others"), "{v}");
    let made = state().await;
    assert_ne!(made, before);
    e.done("DELETE", &format!("{ALL}/first"), json!({})).await;
    assert_ne!(state().await, made);

    // Between the count and the write: the last place is taken there.
    let (reached, go) = e.store.pause_after_next_get(at(OURS_KEY));
    let meanwhile = async {
        reached.await.unwrap();
        e.done("PUT", &format!("{ALL}/first"), says(true, false))
            .await;
        drop(go);
    };
    let asked = ("PUT", OURS, says(true, false));
    let (status, v) = e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, 400, "{v}");
    assert!(v.contains("32 others"), "{v}");
    assert!(e.store.get(&at(OURS_KEY)).await.unwrap().is_none());
    e.done("DELETE", &format!("{ALL}/first"), json!({})).await;

    let (reached, go) = e.store.pause_after_next_get(at(ACME_STATE));
    let meanwhile = async {
        reached.await.unwrap();
        let suspension = e.suspension_to(&org(), "changes").await;
        drop(go);
        suspension
    };
    let asked = e.by_key("PUT", OURS, says(true, false));
    let ((status, v), suspension) = tokio::join!(asked, meanwhile);
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"]["details"][0]["reason"], "SUSPENDED", "{v}");
    e.resume(&suspension).await;

    let (reached, go) = e.store.pause_after_next_get(at(ACME_STATE));
    let meanwhile = async {
        reached.await.unwrap();
        change_state(&e.st, &org(), e.acme, Meanwhile::DeleteBegan).await;
        drop(go);
    };
    let asked = ("PUT", OURS, says(true, false));
    let (status, v) = e.call_beside(Roles::default(), asked, meanwhile).await;
    assert_eq!(status, 400, "{v}");
    assert!(e.store.get(&at(OURS_KEY)).await.unwrap().is_none());
    e.store.shutdown().await.unwrap();
}

/// Q754: while the organization is suspended nothing is agreed or changed, and what was can be ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agreement_is_ended_past_a_suspension_and_not_made() {
    for level in LEVELS {
        let e = Env::with_partner().await;
        e.grant(&org(), "admin", "ada").await;
        e.done("PUT", OURS, says(true, true)).await;
        let suspension = e.suspension_to(&org(), level).await;
        for body in [says(true, false), says(true, true)] {
            refused(
                e.says(e.user("ada"), ("PUT", OURS, body)).await,
                403,
                "is suspended by the platform's operator",
            );
        }
        // The other side is not suspended.
        e.done("PUT", THEIRS, says(true, true)).await;
        let (status, v) = e.says(e.user("ada"), ("DELETE", OURS, json!({}))).await;
        assert_eq!(status, 200, "{level}: {v}");
        assert!(e.store.get(&at(OURS_KEY)).await.unwrap().is_none());
        e.resume(&suspension).await;
        e.done("PUT", OURS, says(true, false)).await;
        e.store.shutdown().await.unwrap();
    }
}
