//! Roles and deny rules for people of another organization, by requests: `partner` names those of `acme`.

use torngat_api::deny::{MAX_DENY_EXCEPTIONS, MAX_DENY_PRINCIPALS};
use torngat_store::MAX_SET_KEYS;

use super::super::super::conditions::saved::knows_tags;
use super::services::{CI, beside};
use super::*;

const ON_ORG: &str = "/v1/orgs/partner/roleBindings";
const ON_SITE: &str = "/v1/orgs/partner/projects/web/roleBindings";
const RULES: &str = "/v1/orgs/partner/denyRules";

fn partner() -> Scope {
    let org = Name::new("partner").unwrap();
    Scope::Organization { org }
}

fn who_of(org: &str, kind: &str, provider: &str, id: &str) -> Value {
    json!({"kind": kind, "organization": org, "provider": provider, "id": id})
}

/// `ann` of `acme`.
fn ann() -> Value {
    who_of("acme", "user", "idp", "ann")
}

fn role(role: &str, principal: Value) -> Value {
    json!({"spec": {"role": role, "principal": principal}})
}

/// A rule on `partner` itself about `principals`, but for `except`, who change nothing.
fn rule(principals: Value, except: Value) -> Value {
    let on = json!({"kind": "organization", "org": "partner"});
    let spec = json!({"principals": principals, "except": except, "sets": ["changes"]});
    json!({"node": on, "spec": spec})
}

fn new_rule(name: &str) -> String {
    format!("{RULES}?deny_rule_id={name}")
}

impl SignedIn {
    async fn stored_in_partner(&self) -> usize {
        let kept = |family: &[&str]| Prefix::new("iam", family.iter().copied()).unwrap();
        let all = [
            kept(&["orgs", "partner", "bindings"]),
            kept(&["orgs", "partner", "projects"]),
            kept(&["orgs", "partner", "denyrules"]),
        ];
        self.e.store.read_prefixes(&all).await.unwrap().0.len()
    }

    /// Makes `org`, with a provider, whose people may come too: what it says of `partner`.
    async fn agrees_too(&self, org: &str) -> String {
        testing::write_project(&self.e.store, org, "web").await;
        self.provider_at(org).await;
        let theirs = format!("/v1/orgs/{org}/externalOrganizations/partner");
        let ours = format!("/v1/orgs/partner/externalOrganizations/{org}");
        self.e.done("PUT", &theirs, says(false, true)).await;
        self.e.done("PUT", &ours, says(true, false)).await;
        theirs
    }

    /// The administrator's request about somebody of `acme` is refused before anything is stored: the
    /// status and the message.
    async fn not_named(&self, uri: &str, body: Value) -> (String, String) {
        let (code, v) = self.e.by_key("POST", uri, body).await;
        assert_eq!(code, 400, "{uri}: {v}");
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        (text(&v["error"]["status"]), text(&v["error"]["message"]))
    }
}

/// A guest with a role on the organization itself may ask why somebody has a permission in it, as its own people
/// with that role may; one without may not. About the guest nobody is told anything, the guest neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_asks_why_as_the_organization_s_own_people_do() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    s.keys.settled().await;
    let switch = s.switches(&s.signed("ann").await).await;
    let asks = async |principal: Value| {
        let on = json!({"kind": "organization", "org": "partner"});
        let body = json!({"principal": principal, "permission": "iam.policy.get", "node": on});
        let why = "/v1/orgs/partner/policy:troubleshoot";
        let (status, _, v) = s.send(request("POST", why, &switch, body)).await;
        (status.as_u16(), v)
    };
    let own = || json!({"kind": "user", "provider": "idp", "id": "eve"});
    s.grant_guest(&site(), "admin", "ann").await;
    assert_eq!(asks(own()).await.0, 403);
    s.grant_guest(&partner(), "auditor", "ann").await;
    let (status, told) = asks(own()).await;
    assert_eq!((status, &told["access"]), (200, &json!("denied")), "{told}");
    assert_eq!(told["role_bindings"], json!([]), "nothing of the guest's");
    let (status, v) = asks(ann()).await;
    assert_eq!(status, 400);
    assert!(
        v.to_string().contains("administrator of that organization"),
        "{v}"
    );
    s.end().await;
}

/// An administrator gives a role to a person of another organization, on the organization or a project of it,
/// and it counts from the next request on, until it is taken back. It is stored and answered with whose
/// person it is, and is no role of the organization's own `ann`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_given_to_a_person_of_another_organization() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    s.keys.settled().await;
    let switch = s.switches(&s.signed("ann").await).await;
    for uri in [ON_ORG, ON_SITE] {
        assert_eq!(s.get(SITE, &switch).await.0, 403);
        let made = s.e.done("POST", uri, role("viewer", ann())).await;
        let mut want = ann();
        want["organization_uid"] = json!(s.e.acme);
        want["provider_uid"] = json!(IDP);
        assert_eq!(made["spec"]["principal"], want);
        assert_eq!(made["status"], json!({"applies": true}));
        assert_eq!(s.get(SITE, &switch).await.0, 200, "{uri}");

        let one = format!("{uri}/{}", made["metadata"]["uid"].as_str().unwrap());
        assert_eq!(s.e.done("GET", &one, json!({})).await, made);
        let all = s.e.done("GET", uri, json!({})).await;
        assert_eq!(all["items"], json!([made]));
        let (code, v) = s.e.by_key("POST", uri, role("viewer", ann())).await;
        assert_eq!(code, 409, "{v}");
        assert!(v.to_string().contains("of orgs/acme"), "{v}");

        // The organization's own person of that name and of a provider of that name is another.
        let mut own = ann();
        own.as_object_mut().unwrap().remove("organization");
        let own = s.e.done("POST", uri, role("viewer", own)).await;
        assert_ne!(own["spec"]["principal"]["provider_uid"], json!(IDP));
        s.e.done("DELETE", &one, json!({})).await;
        assert_eq!(s.get(SITE, &switch).await.0, 403, "{uri}: taken back");
    }
    s.end().await;
}

/// A role for a group counts for whom their own organization's provider says is in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_given_to_a_group_of_another_organization() {
    let s = SignedIn::agreed().await;
    let switch = s.switches(&s.signed("ann").await).await;
    let (_, _, who) = s.get(WHO, &switch).await;
    let group = who["groups"][0].as_str().unwrap().to_owned();
    let other = who_of("acme", "group", "idp", "nobody-is-in-it");
    s.e.done("POST", ON_SITE, role("viewer", other)).await;
    assert_eq!(s.get(SITE, &switch).await.0, 403);
    let theirs = who_of("acme", "group", "idp", &group);
    s.e.done("POST", ON_SITE, role("viewer", theirs)).await;
    assert_eq!(s.get(SITE, &switch).await.0, 200);
    s.end().await;
}

/// Without both halves of the agreement nobody of another organization is named, and an administrator is
/// told that alone, whichever half is missing, whether that organization is there, and whatever is wrong
/// with it. With both, what is wrong with the provider is said. Nothing is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_is_named_of_another_organization_must_be_let_in() {
    let s = SignedIn::agreed().await;
    let asks = async |org: &str, provider: &str| {
        let who = who_of(org, "user", provider, "ann");
        let mut said = Vec::new();
        for uri in [ON_ORG, ON_SITE] {
            said.push(s.not_named(uri, role("viewer", who.clone())).await);
        }
        let about = [
            rule(json!([who]), json!([])),
            rule(json!([{"kind": "users"}]), json!([who])),
        ];
        for body in about {
            said.push(s.not_named(&new_rule("r"), body).await);
        }
        assert!(said.iter().all(|one| *one == said[0]), "{said:?}");
        said.remove(0)
    };
    // The same text but for the name that was asked for.
    let nowhere = asks("nowhere", "idp").await;
    assert_eq!(nowhere.0, "FAILED_PRECONDITION");
    assert!(nowhere.1.contains("have not both agreed"), "{}", nowhere.1);
    let nothing = (nowhere.0.clone(), nowhere.1.replace("nowhere", "acme"));
    let is_nothing = async |what: &str| {
        for provider in ["idp", "none"] {
            assert_eq!(asks("acme", provider).await, nothing, "{what}");
        }
        let everybody = json!([{"kind": "external", "organization": "acme"}]);
        let everybody = rule(everybody, json!([]));
        let told = s.not_named(&new_rule("r"), everybody).await;
        assert_eq!(told, nothing, "{what}");
    };

    for (ours, theirs) in [
        (says(true, false), says(true, false)),
        (says(false, true), says(false, true)),
        (says(true, false), says(false, true)),
    ] {
        s.e.done("PUT", LETS_OUT, ours).await;
        s.e.done("PUT", LETS_IN, theirs).await;
        is_nothing("one half").await;
    }
    s.agree().await;
    for key in [LETS_IN_KEY, LETS_OUT_KEY, ACME_STATE] {
        let was = s.e.raw(key).await.value;
        s.e.put(key, json!({"v": 9})).await;
        is_nothing(key).await;
        s.e.put_raw(key, was).await;
    }
    let was = s.e.raw(ACME_STATE).await.value;
    for life in ["deleting", "gone"] {
        let mut other: Value = serde_json::from_slice(&was).unwrap();
        other[life] = json!("2026-12-26T00:00:00Z");
        s.e.put(ACME_STATE, other).await;
        is_nothing(life).await;
    }
    s.e.put_raw(ACME_STATE, was).await;

    let (status, why) = asks("acme", "none").await;
    assert_eq!(status, "INVALID_ARGUMENT");
    assert_eq!(why, "there is no identity provider none of orgs/acme");
    s.change(|r| r["spec"]["disabled"] = json!(true)).await;
    let (status, why) = asks("acme", "idp").await;
    assert_eq!(status, "FAILED_PRECONDITION");
    assert_eq!(why, "identity provider idp of orgs/acme is disabled");
    s.e.put(IDP_KEY, json!({"v": 9})).await;
    let (_, why) = asks("acme", "idp").await;
    assert!(why.ends_with("has a record that cannot be read"), "{why}");

    for (org, why) in [
        ("partner", "not its own"),
        ("system", "the platform's own organization, system,"),
    ] {
        let who = who_of(org, "user", "idp", "ann");
        let told = s.not_named(ON_SITE, role("viewer", who)).await.1;
        assert!(told.contains(why), "{told}");
    }
    // Its service accounts come in a later step.
    let owner = json!({"kind": "organization", "org": "acme"});
    let account = json!({"kind": "service_account", "owner": owner, "account": "app"});
    let told = s.not_named(ON_SITE, role("viewer", account)).await.1;
    assert!(told.contains("only in its own organization"), "{told}");
    assert_eq!(s.stored_in_partner().await, 0);
    s.end().await;
}

/// What ends between the check of who is named and the write wins, on either side, and nothing is made:
/// their administrator changes the organization's own state key alone, the other one's theirs alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_ends_while_somebody_is_named_wins() {
    for what in [
        End::ProviderStopped,
        End::ProviderChanged,
        End::LetsOut,
        End::LetsIn,
        End::Gone,
    ] {
        for (uri, body) in [
            (ON_ORG.to_owned(), role("viewer", ann())),
            (ON_SITE.to_owned(), role("viewer", ann())),
            (new_rule("r"), rule(json!([ann()]), json!([]))),
        ] {
            let mut s = SignedIn::agreed().await;
            // Only the read of what was agreed has it among its keys.
            let held = s.held_after_reading_of(LETS_IN_KEY);
            let meanwhile = async {
                held.until_entered(1).await;
                s.ends(what, "").await;
                held.go.add_permits(1);
                // It is read again before it is answered.
                held.until_entered(2).await;
                held.go.add_permits(1);
            };
            let ((code, v), ()) = tokio::join!(s.e.by_key("POST", &uri, body), meanwhile);
            // Other settings of the provider leave it the same one: it is named after all.
            let want = if what == End::ProviderChanged {
                200
            } else {
                400
            };
            assert_eq!(code, want, "{what:?} {uri}: {v}");
            let made = usize::from(want == 200);
            assert_eq!(s.stored_in_partner().await, made, "{what:?} {uri}");
            s.end().await;
        }
    }
}

/// What a role for somebody of another organization gives is said with it, and why it gives nothing: that
/// its people are not let in, in one word whatever the reason, or what is wrong with the provider there.
/// It is not taken away by any of that, and gives again once it can. It does not keep the other
/// organization's provider in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_of_a_guest_says_whether_it_counts() {
    let s = SignedIn::agreed().await;
    let made = s.e.done("POST", ON_SITE, role("viewer", ann())).await;
    let one = format!("{ON_SITE}/{}", made["metadata"]["uid"].as_str().unwrap());
    let status = async || {
        let read = s.e.done("GET", &one, json!({})).await;
        let all = s.e.done("GET", ON_SITE, json!({})).await;
        assert_eq!(all["items"][0]["status"], read["status"]);
        let policy = "/v1/orgs/partner/projects/web/policy";
        let policy = s.e.done("GET", policy, json!({})).await;
        assert_eq!(policy["bindings"][0]["status"], read["status"]);
        read["status"].clone()
    };
    let counts = json!({"applies": true});
    let not = |why: &str| json!({"applies": false, "reason": why});
    assert_eq!(status().await, counts);
    for end in [End::LetsOut, End::LetsIn] {
        s.ends(end, "").await;
        assert_eq!(status().await, not("external_not_allowed"), "{end:?}");
        s.agree().await;
        assert_eq!(status().await, counts, "{end:?}");
    }
    let was = s.e.raw(IDP_KEY).await.value;
    s.e.put(IDP_KEY, json!({"v": 9})).await;
    assert_eq!(status().await, json!({}), "not known");
    s.e.put_raw(IDP_KEY, was).await;
    s.change(|r| r["spec"]["disabled"] = json!(true)).await;
    assert_eq!(status().await, not("provider_disabled"));
    s.e.done("DELETE", "/v1/orgs/acme/identityProviders/idp", json!({}))
        .await;
    assert_eq!(status().await, not("provider_gone"));
    s.gone(Vec::new()).await;
    assert_eq!(status().await, not("external_not_allowed"));
    s.e.done("DELETE", &one, json!({})).await;
    s.end().await;
}

/// Many of many organizations are told in one list, each by what it rests on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_says_of_many_organizations_whether_a_role_counts() {
    let s = SignedIn::agreed().await;
    let mut want = Vec::new();
    for i in 0..9 {
        let org = format!("o{i}");
        let theirs = s.agrees_too(&org).await;
        let who = who_of(&org, "user", "idp", "ann");
        s.e.done("POST", ON_SITE, role("viewer", who)).await;
        if i % 3 == 1 {
            s.e.done("DELETE", &theirs, json!({})).await;
        }
        want.push((org, i % 3 != 1));
    }
    let all = s.e.done("GET", ON_SITE, json!({})).await;
    let items = all["items"].as_array().unwrap().iter();
    let mut told: Vec<_> = items
        .map(|b| {
            let org = b["spec"]["principal"]["organization"].as_str().unwrap();
            (org.to_owned(), b["status"]["applies"].as_bool().unwrap())
        })
        .collect();
    told.sort();
    assert_eq!(told, want);
    s.end().await;
}

/// All that a list reads of other organizations is over by one time, so that a slow store keeps its turn, of
/// a few for everybody, no longer than one read. Here each read is answered in time and all are not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_many_organizations_is_read_by_one_time() {
    let mut s = SignedIn::agreed().await;
    for i in 0..9 {
        let org = format!("o{i}");
        s.agrees_too(&org).await;
        let who = who_of(&org, "user", "idp", "ann");
        s.e.done("POST", ON_SITE, role("viewer", who)).await;
    }
    s.e.st.loads = Loads::with(4, 4, Duration::from_secs(2));
    let held = Held::new(&s.e.store);
    s.e.st.seam = s.e.st.seam.clone().with_read_index(held.clone());
    let slow = async {
        for n in 1..100 {
            held.until_entered(n).await;
            tokio::time::sleep(Duration::from_millis(1200)).await;
            held.go.add_permits(1);
        }
    };
    let (status, v) = tokio::select! {
        answer = s.e.by_key("GET", ON_SITE, json!({})) => answer,
        () = slow => unreachable!(),
    };
    assert_eq!(status, 503, "{v}");
    held.go.add_permits(1000);
    s.e.done("GET", ON_SITE, json!({})).await;
    s.end().await;
}

/// Role bindings can name more providers of one organization than it can have, as those that are gone stay
/// named: of those beyond one read it is not said whether they count, and the rest is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn more_providers_than_there_can_be_are_not_known() {
    let s = SignedIn::agreed().await;
    let of = uid(&s.e.store, &site()).await;
    s.grant_guest(&site(), "viewer", "ann").await;
    for i in 0..MAX_SET_KEYS {
        let binding = Uuid::now_v7();
        let mut record = grant(binding, &site(), Some(of), "viewer", "ann");
        record["principal"]["organization"] = json!("acme");
        record["principal"]["organization_uid"] = json!(s.e.acme);
        record["principal"]["provider"] = json!(format!("p{i:02}"));
        record["principal"]["provider_uid"] = json!(Uuid::now_v7());
        let key = format!("iam/orgs/partner/projects/web/bindings/{binding}");
        s.e.put(&key, record).await;
    }
    let all = s.e.done("GET", ON_SITE, json!({})).await;
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 1 + MAX_SET_KEYS);
    for b in items {
        let provider = &b["spec"]["principal"]["provider"];
        let want = if provider == "idp" {
            json!({"applies": true})
        } else {
            json!({})
        };
        assert_eq!(b["status"], want, "{provider}");
    }
    s.end().await;
}

/// A guest who is `admin` does what one of the organization does (owner's decision Q818): they give roles
/// to its people and to their own colleagues, make a rule, and take another administrator's role. The
/// last one of the organization's own stays, as a guest is not one: not for who takes their own role
/// away either, which takes nothing from the organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_administrator_is_an_administrator() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    let own = |id: &str| json!({"kind": "user", "provider": "idp", "id": id});
    let grants = async |who: Value| {
        let made = s.e.done("POST", ON_ORG, role("admin", who)).await;
        format!("{ON_ORG}/{}", made["metadata"]["uid"].as_str().unwrap())
    };
    let (first, second) = (grants(own("olga")).await, grants(own("omar")).await);
    let guest = grants(ann()).await;
    let switch = s.switches(&s.signed("ann").await).await;
    let asks = async |method: &str, uri: &str, body: Value| {
        let (status, _, v) = s.send(request(method, uri, &switch, body)).await;
        (status.as_u16(), v)
    };
    let bob = who_of("acme", "user", "idp", "bob");
    for (uri, body) in [
        (ON_SITE.to_owned(), role("viewer", own("otto"))),
        (ON_SITE.to_owned(), role("editor", bob.clone())),
        (new_rule("r"), rule(json!([bob]), json!([]))),
    ] {
        let (status, v) = asks("POST", &uri, body).await;
        assert_eq!(status, 200, "{uri}: {v}");
    }
    let (status, v) = asks("DELETE", &first, json!({})).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = asks("DELETE", &second, json!({})).await;
    let said = &v["error"]["status"];
    assert_eq!((status, said), (409, &json!("WOULD_LOCK_OUT")), "{v}");
    let (status, v) = asks("DELETE", &guest, json!({})).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(asks("GET", ON_ORG, json!({})).await.0, 403);
    s.end().await;
}

/// Who may ask for a role for a time is read by a guest whose role lets them, and by a service that acts
/// as an account with one. Without it neither is told that there are any: none names somebody of another
/// organization, not where it names their provider and identifier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_reads_who_may_ask_for_a_role_by_a_role_alone() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    let all = "/v1/orgs/partner/eligibilities";
    let own = |id: &str| json!({"kind": "user", "provider": "idp", "id": id});
    let asked = json!({
        "node": {"kind": "organization", "org": "partner"},
        "spec": {"role": "viewer", "principal": own("ann"), "max_seconds": 300,
            "approvers": [own("bob")]},
    });
    let made = s.e.done("POST", all, asked).await;
    let one = format!("{all}/{}", made["metadata"]["uid"].as_str().unwrap());

    let (reference, _) = s.has_services().await;
    let service = s.acts(&reference).await;
    let switch = s.switches(&s.signed("ann").await).await;
    let read = async |status: u16| {
        let of_service = |uri: &str| beside(CI, &service, "GET", uri, json!(null));
        let of_guest = |uri: &str| request("GET", uri, &switch, json!(null));
        for (uri, want) in [(all, json!({"items": [made]})), (&one, made.clone())] {
            for asked in [of_service(uri), of_guest(uri)] {
                let (got, _, v) = s.send(asked).await;
                assert_eq!(got, status, "{uri}: {v}");
                assert!(status != 200 || v == want, "{uri}: {v}");
            }
        }
    };
    read(403).await;
    let owner = json!({"kind": "organization", "org": "partner"});
    let app = json!({"kind": "service_account", "owner": owner, "account": "app"});
    for to in [&ann(), &app] {
        s.e.done("POST", ON_ORG, role("viewer", to.clone())).await;
    }
    read(403).await;
    for to in [ann(), app] {
        s.e.done("POST", ON_ORG, role("auditor", to)).await;
    }
    read(200).await;
    s.end().await;
}

/// A guest asks for no role for a time, whatever role they have there and though an eligibility names
/// somebody of their identifier: it is somebody of that organization. With a role they read the requests
/// of others, and end one, also under a suspension.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_asks_for_no_role() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    let own = |id: &str| json!({"kind": "user", "provider": "idp", "id": id});
    let to = json!({
        "node": {"kind": "organization", "org": "partner"},
        "spec": {"role": "viewer", "principal": own("ann"), "max_seconds": 300,
            "approvers": [own("bob")]},
    });
    let made = s.e.done("POST", "/v1/orgs/partner/eligibilities", to).await;
    let by = made["metadata"]["uid"].clone();
    let provider_uid = made["spec"]["principal"]["provider_uid"].clone();
    let all = "/v1/orgs/partner/accessRequests";
    let id = Uuid::now_v7();
    let org_uid = uid(&s.e.store, &partner()).await;
    let there = json!({
        "v": 1, "uid": id, "org_uid": org_uid, "kind": "member", "eligibility": by,
        "asker": {"kind": "user", "provider": "idp", "provider_uid": provider_uid, "id": "ann"},
        "reason": "full", "request_time": "2026-12-28T10:00:00Z", "answer_by": "2999-12-28T10:00:00Z",
        "asked": {"role": "viewer", "node": {"kind": "organization", "org": "partner"},
            "node_uid": org_uid, "seconds": 300},
    });
    s.e.put(&format!("iam/orgs/partner/requests/{id}"), there)
        .await;
    let (one, end) = (format!("{all}/{id}"), format!("{all}/{id}:cancel"));
    let switch = s.switches(&s.signed("ann").await).await;
    let asks = async |method: &str, uri: &str, body: Value, status: u16| {
        let (got, _, v) = s.send(request(method, uri, &switch, body)).await;
        assert_eq!(got, status, "{method} {uri}: {v}");
        v
    };
    let ask = || json!({"eligibility": by, "reason": "full"});
    asks("POST", all, ask(), 403).await;
    for uri in [all, &one] {
        asks("GET", uri, json!(null), 403).await;
    }
    asks("POST", &end, json!({}), 403).await;
    s.e.done("POST", ON_ORG, role("admin", ann())).await;
    asks("POST", all, ask(), 403).await;
    let read = asks("GET", all, json!(null), 200).await;
    assert_eq!(read["items"][0]["uid"], json!(id));
    asks("GET", &one, json!(null), 200).await;
    s.e.suspension_to(&partner(), "changes").await;
    let ended = asks("POST", &end, json!({}), 200).await;
    // Who they are, with where they are from.
    assert_eq!(ended["ended"]["who"]["organization"], "acme");
    s.end().await;
}

/// A guest who has the role `admin` ends a role that an approval gave, and one without a role does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_administrator_revokes_a_role_for_a_time() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    let own = |id: &str| json!({"kind": "user", "provider": "idp", "id": id});
    let to = json!({
        "node": {"kind": "organization", "org": "partner"},
        "spec": {"role": "viewer", "principal": own("olga"), "max_seconds": 300,
            "approvers": [own("otto")]},
    });
    let made = s.e.done("POST", "/v1/orgs/partner/eligibilities", to).await;
    let session = async |id: &str| {
        let (status, _, v) = s.signs_in_at("partner", id).await;
        assert_eq!(status, 201, "{v}");
        v["token"].as_str().unwrap().to_owned()
    };
    let asks = async |by: &str, uri: &str, body: Value, status: u16| {
        let (got, _, v) = s.send(request("POST", uri, by, body)).await;
        assert_eq!(got, status, "{uri}: {v}");
        v
    };
    let all = "/v1/orgs/partner/accessRequests";
    let ask = json!({"eligibility": made["metadata"]["uid"], "reason": "full"});
    let asked = asks(&session("olga").await, all, ask, 200).await;
    let one = |how: &str| format!("{all}/{}:{how}", asked["uid"].as_str().unwrap());
    let given = asks(&session("otto").await, &one("approve"), json!({}), 200).await;
    let binding = given["approved"]["binding"].as_str().unwrap();
    let binding = at(&format!("iam/orgs/partner/bindings/{binding}"));
    let switch = s.switches(&s.signed("ann").await).await;
    asks(&switch, &one("revoke"), json!({}), 403).await;
    assert!(s.e.store.get(&binding).await.unwrap().is_some());
    s.e.done("POST", ON_ORG, role("admin", ann())).await;
    let ended = asks(&switch, &one("revoke"), json!({}), 200).await;
    assert_eq!(ended["ended"]["who"]["organization"], "acme");
    assert!(s.e.store.get(&binding).await.unwrap().is_none());
    s.end().await;
}

/// An administrator who comes from another organization answers no request of the platform's support, and is
/// told what anybody else is; what somebody of this one approved they end, as an administrator (#552).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_administrator_does_not_answer_support() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    s.e.done("POST", ON_ORG, role("admin", ann())).await;
    let otto = json!({"kind": "user", "provider": "idp", "id": "otto"});
    s.e.done("POST", ON_ORG, role("admin", otto)).await;
    let asks = "/v1/platform/organizations/partner/accessRequests";
    let asked = s.e.done("POST", asks, json!({"reason": "full"})).await;
    let answers = async |by: &str, (id, how): (&str, &str), status: u16| {
        let uri = format!("/v1/orgs/partner/accessRequests/{id}:{how}");
        let (got, _, v) = s.send(request("POST", &uri, by, json!({}))).await;
        assert_eq!(got, status, "{uri}: {v}");
        v
    };
    let id = asked["uid"].as_str().unwrap();
    let switch = s.switches(&s.signed("ann").await).await;
    for how in ["approve", "deny"] {
        let refused = answers(&switch, ("none", how), 403).await;
        assert_eq!(answers(&switch, (id, how), 403).await, refused, "{how}");
    }
    let (status, _, v) = s.signs_in_at("partner", "otto").await;
    assert_eq!(status, 201, "{v}");
    let otto = v["token"].as_str().unwrap();
    answers(otto, (id, "approve"), 200).await;
    let ended = answers(&switch, (id, "revoke"), 200).await;
    assert_eq!(ended["ended"]["who"]["organization"], "acme");
    s.end().await;
}

/// A rule by request about everybody who comes from another organization, or one person of it, holds
/// them and nobody else, and lets through whom it excepts. It stays when the agreement ends, and holds
/// again whoever comes by a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_is_made_about_people_of_another_organization() {
    let s = SignedIn::agreed().await;
    for id in ["ann", "bob"] {
        let who = who_of("acme", "user", "idp", id);
        s.e.done("POST", ON_SITE, role("editor", who)).await;
    }
    let changes = async |id: &str| {
        let switch = s.switches(&s.signed(id).await).await;
        let body = json!({"labels": {"at": Uuid::now_v7()}});
        let (status, _, _) = s.send(request("PATCH", SITE, &switch, body)).await;
        status.as_u16()
    };
    assert_eq!((changes("ann").await, changes("bob").await), (200, 200));
    let everybody = || json!([{"kind": "external", "organization": "acme"}]);
    for (name, body, want) in [
        ("all-but-ann", rule(everybody(), json!([ann()])), (200, 403)),
        ("ann", rule(json!([ann()]), json!([])), (403, 200)),
        (
            "users-but-theirs",
            rule(json!([{"kind": "users"}]), everybody()),
            (200, 200),
        ),
    ] {
        let made = s.e.done("POST", &new_rule(name), body).await;
        let text = made["spec"].to_string();
        assert!(text.contains(&s.e.acme.to_string()), "{text}");
        let found = (changes("ann").await, changes("bob").await);
        assert_eq!(found, want, "{name}");
        s.ends(End::LetsIn, "").await;
        s.agree().await;
        let found = (changes("ann").await, changes("bob").await);
        assert_eq!(found, want, "{name}, agreed again");
        s.e.done("DELETE", &format!("{RULES}/{name}"), json!({}))
            .await;
    }
    s.end().await;
}

/// The removal of the last `admin` rests on the super admin too, and is taken with the most conditions
/// that let a request write: those of a guest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_removes_the_last_admin() {
    let s = SignedIn::agreed().await;
    s.provider_at("partner").await;
    s.keys.settled().await;
    s.grant_guest(&partner(), "admin", "ann").await;
    let olga = json!({"kind": "user", "provider": "idp", "id": "olga"});
    let made = s.e.done("POST", ON_ORG, role("admin", olga)).await;
    let last = format!("{ON_ORG}/{}", made["metadata"]["uid"].as_str().unwrap());
    let switch = s.switches(&s.signed("ann").await).await;
    let removes = async |status: u16| {
        let asked = request("DELETE", &last, &switch, json!(null));
        let (got, _, v) = s.send(asked).await;
        assert_eq!(got, status, "{v}");
    };
    removes(409).await;
    s.an_super_admin("partner").await;
    removes(200).await;
    removes(404).await;
    s.end().await;
}

/// The writes with the most conditions that name people of others are taken from a guest, whose request
/// has two more: a rule on a project about people of eight organizations, and a role binding there of a
/// custom role, both under a condition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_names_people_of_as_many_organizations_as_can_be() {
    let mut s = SignedIn::agreed().await;
    let _program = s.e.judged_by(knows_tags);
    s.app = customers(&s.e.st, &s.keys);
    s.grant_guest(&partner(), "admin", "ann").await;
    let mut named = Vec::new();
    for i in 0..MAX_DENY_PRINCIPALS + MAX_DENY_EXCEPTIONS {
        let org = format!("o{i}");
        s.agrees_too(&org).await;
        named.push(who_of(&org, "group", "idp", "ops"));
    }
    let switch = s.switches(&s.signed("ann").await).await;
    let makes = async |uri: &str, body: Value| {
        let (status, _, v) = s.send(request("POST", uri, &switch, body)).await;
        assert_eq!(status, 200, "{uri}: {v}");
        v
    };
    let env = makes("/v1/orgs/partner/tagKeys", env_key()).await;
    let condition = json!({"formula": "resource.tags.env == 'prod'"});
    let (about, except) = named.split_at(MAX_DENY_PRINCIPALS);
    let mut wide = rule(json!(about), json!(except));
    wide["node"] = json!({"kind": "project", "org": "partner", "project": "web"});
    wide["spec"]["condition"] = condition.clone();
    makes(&new_rule("wide"), wide).await;

    let own = json!({"title": "t", "permissions": ["network.networks.get"]});
    makes("/v1/orgs/partner/roles?role_id=ops", own).await;
    // Of another organization than the guest's own, whose state key is a condition beside theirs, and of
    // their own, whose state key is there once.
    for mut to in [named[0].clone(), ann()] {
        to["id"] = json!("p");
        let mut body = role("ops", to);
        body["spec"]["role_owner"] = json!("organization");
        body["spec"]["condition"] = condition.clone();
        let made = makes(ON_SITE, body).await;
        let tags = &made["spec"]["condition"]["tags"];
        assert_eq!(tags[0]["key_uid"], env["uid"], "{made}");
    }
    s.end().await;
}
