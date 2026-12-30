//! An organization's local users (`crate::local_users`): through the gate, at another organization that
//! they switch, and named by role bindings and deny rules. They are stored here as the acts on them
//! ([`super::users`]) store them, with the organization's state key put again.

use torngat_accounts::User as LocalUser;
use torngat_api::iam::MAX_ROLE_BINDINGS_PER_NODE;
use torngat_api::identity::Groups;
use torngat_api::session::SESSION_ENDED;
use torngat_iam::{LOCAL_PROVIDER, Person, PersonOwner, StoredSession, Subject};
use torngat_store::Prefix;

use super::super::grants::WEB;
use super::super::troubleshoot::{CREATE, LIST, WHY, effects, question};
use super::session::key_of;
use super::switch::WHO;
use super::*;

const SITE: &str = "/v1/orgs/partner/projects/web/networks/n1";
const SITE_KEY: &str = "network/orgs/partner/projects/web/networks/n1";
const PARTNERS: &str = "/v1/orgs/partner/roleBindings";
const ON_SITE: &str = "/v1/orgs/partner/projects/web/roleBindings";

fn at_user(uid: Uuid) -> String {
    format!("iam/orgs/acme/local/users/{uid}")
}

/// The principal `id` of the local users of the organization that names them, or of `of`.
pub(super) fn local(of: Option<&str>, id: impl std::fmt::Display) -> Value {
    let id = id.to_string();
    let mut who = json!({"kind": "user", "provider": LOCAL_PROVIDER, "id": id});
    if let Some(of) = of {
        who["organization"] = json!(of);
    }
    who
}

/// The same, a group of them.
pub(super) fn group(of: Option<&str>, id: impl std::fmt::Display) -> Value {
    let mut group = local(of, id);
    group["kind"] = json!("group");
    group
}

pub(super) fn gives(role: &str, to: Value) -> Value {
    json!({"spec": {"role": role, "principal": to}})
}

/// A rule on the organization `org` that nobody of `about` changes anything, but for `except`.
pub(super) fn rule(org: &str, about: &[Value], except: &[Value]) -> Value {
    let spec = json!({"principals": about, "except": except, "sets": ["changes"]});
    json!({"node": {"kind": "organization", "org": org}, "spec": spec})
}

pub(super) const ELIGIBLE: &str = "/v1/orgs/acme/eligibilities";

/// The place that is all of the organization `org`.
pub(super) fn all_of(org: &str) -> Value {
    json!({"kind": "organization", "org": org})
}

/// An eligibility for `role` on `on`, for `who`, which `approver` approves.
pub(super) fn lets_ask(on: Value, role: &str, who: Value, approver: Value) -> Value {
    json!({"node": on, "spec": {
        "role": role, "principal": who, "approvers": [approver], "max_seconds": 3600,
    }})
}

fn message(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap()
}

fn ended((status, _, v): &Answered) -> bool {
    *status == 401 && reason(v) == SESSION_ENDED
}

fn labels() -> Value {
    json!({"labels": {"at": Uuid::now_v7()}})
}

pub(super) fn named(org: Uuid, uid: Uuid, name: &str) -> LocalUser {
    LocalUser::new(org, uid, name, "", "test", now()).unwrap()
}

impl SignedIn {
    /// Stores a new local user of `acme`.
    pub(super) async fn local_user(&self, name: &str) -> LocalUser {
        let user = named(self.e.acme, Uuid::now_v7(), name);
        self.stores(&user).await;
        user
    }

    pub(super) async fn stores(&self, user: &LocalUser) {
        self.becomes(user.uid(), Some(user.encode().unwrap())).await;
    }

    /// `value` is what is stored of the user `uid` from now on; `None`: nothing.
    async fn becomes(&self, uid: Uuid, value: Option<Vec<u8>>) {
        let key = at(&at_user(uid));
        let write = match value {
            Some(value) => Operation::Put { key, value },
            None => Operation::Delete { key },
        };
        self.e.moves(&org(), vec![write]).await;
    }

    /// Stores a session of `user`, as a sign-in now would: its text.
    pub(super) async fn session_of(&self, user: &LocalUser) -> String {
        let person = Person {
            owner: PersonOwner::Organization {
                name: acme(),
                uid: self.e.acme,
            },
            provider: Name::new(LOCAL_PROVIDER).unwrap(),
            provider_uid: self.e.acme,
            subject: Subject::new(&user.uid().to_string()).unwrap(),
            groups: Groups::Stated(user.groups().iter().map(Uuid::to_string).collect()),
            groups_are_names: false,
            until: now() + Duration::from_secs(3600),
            super_admin: false,
        };
        let sign_in = torngat_iam::SignIn {
            person: &person,
            token_iat: now(),
            provider_generation: user.generation(),
            lasts: None,
            renewable: false,
        };
        let cli = Name::new("cli").unwrap();
        let (token, session) = StoredSession::make(&sign_in, cli, now()).unwrap();
        let text = token.encode();
        let value = session.encode().unwrap().unwrap();
        self.e.put_raw(&key_of(&text), value).await;
        text.to_string()
    }

    /// Gives `role` at `uri` to `to`, with the administrator's key.
    pub(super) async fn gives(&self, uri: &str, role: &str, to: Value) -> Value {
        self.e.done("POST", uri, gives(role, to)).await
    }

    /// The refusal of `body` at `uri`, sent with the administrator's key.
    async fn refuses(&self, uri: &str, body: Value) -> String {
        let (status, v) = self.e.by_key("POST", uri, body).await;
        assert_eq!(status, 400, "{uri}: {v}");
        message(&v).to_owned()
    }
}

/// Each act that ends the sessions of a local user, and what else can be at their place, as it leaves the
/// record. `None`: nothing.
fn ends(org: Uuid, user: &LocalUser) -> Vec<(&'static str, Option<Vec<u8>>)> {
    let record = |user: LocalUser| Some(user.encode().unwrap());
    let another = named(org, Uuid::now_v7(), "ann");
    let elsewhere = named(Uuid::now_v7(), user.uid(), "ann");
    let group = Uuid::now_v7();
    let member = user.added_to(group).unwrap().unwrap();
    vec![
        (
            "taken out of a group",
            record(member.removed_from(group).unwrap()),
        ),
        ("put into a group", record(member)),
        ("signed out", record(user.signed_out())),
        ("disabled", record(user.disabled().unwrap())),
        ("deleted", None),
        ("unreadable", Some(b"x".to_vec())),
        ("another user", record(another)),
        ("of another organization", record(elsewhere)),
    ]
}

/// A local user has what is granted to them while their record is there, readable, not disabled and of the
/// generation of their session. Each act that ends their sessions does so at the next request, and for a
/// write that was decided before it; the session does not come back when they are enabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_session_outlives_its_user_s_change() {
    let s = SignedIn::new().await;
    s.e.done("POST", NEW_NETWORK, network()).await;
    let user = s.local_user("ann").await;
    let ann = s.session_of(&user).await;
    let (status, _, v) = s.get(WHOAMI, &ann).await;
    assert_eq!(status, 200, "{v}");
    let who = (&v["provider"], &v["subject"]);
    assert_eq!(who, (&json!("local"), &json!(user.uid())));
    assert_eq!(v["user_name"], "ann");
    assert_eq!(s.get(NETWORKS, &ann).await.0, 403);
    s.gives(WEB, "editor", local(None, user.uid())).await;
    assert_eq!(s.get(NETWORKS, &ann).await.0, 200);
    assert_eq!(s.patch(&ann, async || ()).await.0, 200);
    // A name is not who somebody is.
    let renamed = user.renamed("anna", "Anna").unwrap();
    s.stores(&renamed.unwrap()).await;
    assert_eq!(s.patch(&ann, async || ()).await.0, 200);
    assert_eq!(s.get(WHOAMI, &ann).await.2["user_name"], "anna");

    for (what, after) in ends(s.e.acme, &user) {
        s.stores(&user).await;
        assert_eq!(s.get(NETWORKS, &ann).await.0, 200, "{what}");
        let was = s.e.raw(NETWORK_KEY).await;
        let end = async || s.becomes(user.uid(), after).await;
        let (status, v) = s.patch(&ann, end).await;
        assert_eq!(status, 401, "{what}: {v}");
        assert_eq!(s.e.raw(NETWORK_KEY).await, was, "{what}");
        for uri in [WHOAMI, NETWORKS] {
            let told = s.get(uri, &ann).await;
            assert!(ended(&told), "{what}, {uri}: {}", told.2);
        }
    }
    let user = user.disabled().unwrap().enabled().unwrap();
    s.stores(&user).await;
    assert!(ended(&s.get(NETWORKS, &ann).await));
    let again = s.session_of(&user).await;
    assert_eq!(s.get(NETWORKS, &again).await.0, 200);
    s.end().await;
}

/// The session of a local user is a credential in their own organization alone: elsewhere they are told what
/// they are told where nothing is. Nor does a stored provider vouch for one, with the name `local` and the
/// organization's own uid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_user_is_nobody_elsewhere() {
    let s = SignedIn::new().await;
    testing::write_project(&s.e.store, "beta", "web").await;
    let user = s.local_user("ann").await;
    let ann = s.session_of(&user).await;
    assert_eq!(s.get(WHOAMI, &ann).await.0, 200);
    for path in ["whoami", "roles", "projects/web/networks"] {
        let there = s.get(&format!("/v1/orgs/beta/{path}"), &ann).await;
        let nowhere = s.get(&format!("/v1/orgs/none/{path}"), &ann).await;
        assert_eq!((there.0.as_u16(), &there.2), (401, &nowhere.2), "{path}");
    }
    s.becomes(user.uid(), None).await;
    let mut as_local = s.record(&org(), s.e.acme);
    as_local["metadata"]["name"] = json!(LOCAL_PROVIDER);
    s.e.put("iam/orgs/acme/providers/local", as_local).await;
    assert!(ended(&s.get(WHOAMI, &ann).await));
    s.end().await;
}

/// A local user at another organization: a switch rests on their record at home, as on a provider's, and ends
/// with their sessions, for a write that was decided before too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_of_a_local_user_ends_with_their_sessions() {
    let s = SignedIn::agreed().await;
    let user = s.local_user("ann").await;
    s.gives(ON_SITE, "editor", local(Some("acme"), user.uid()))
        .await;
    let switch = s.switches(&s.session_of(&user).await).await;
    let change = || request("PATCH", SITE, &switch, labels());
    assert_eq!(s.write(change(), SITE_KEY, async || ()).await.0, 200);
    // They are told their own name there, and nobody else is.
    assert_eq!(s.get(WHO, &switch).await.2["user_name"], "ann");
    for (what, after) in ends(s.e.acme, &user) {
        s.stores(&user).await;
        assert_eq!(s.get(SITE, &switch).await.0, 200, "{what}");
        let was = s.e.raw(SITE_KEY).await;
        let end = async || s.becomes(user.uid(), after).await;
        let (status, v) = s.write(change(), SITE_KEY, end).await;
        assert_eq!(status, 401, "{what}: {v}");
        assert_eq!(s.e.raw(SITE_KEY).await, was, "{what}");
        assert!(ended(&s.get(WHO, &switch).await), "{what}");
    }
    s.end().await;
}

/// A role binding, a deny rule and an eligibility name a local user who is there, by their uid, disabled or not:
/// with the organization's own uid in the provider's place, whatever provider is stored as `local`. They name
/// nobody who is not there, and no user as a group. What is said of a role binding and of an eligibility, of who may ask
/// and of who approves, follows its user.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_names_only_a_user_who_is_there() {
    let s = SignedIn::new().await;
    // One that was stored before the name was kept.
    let mut stored = s.record(&org(), Uuid::now_v7());
    stored["metadata"]["name"] = json!(LOCAL_PROVIDER);
    s.e.put("iam/orgs/acme/providers/local", stored).await;
    let (ann, off) = (s.local_user("ann").await, s.local_user("bob").await);
    s.stores(&off.disabled().unwrap()).await;
    let (damaged, nobody) = (Uuid::now_v7(), Uuid::now_v7());
    s.becomes(damaged, Some(b"x".to_vec())).await;
    let upper = ann.uid().to_string().to_uppercase();
    let refused = [
        (
            local(None, nobody),
            format!("there is no local user {nobody}"),
        ),
        (local(None, damaged), "cannot be read".into()),
        (local(None, "ann"), "named by their uid".into()),
        (local(None, &upper), "named by their uid".into()),
        // A user is no group.
        (
            group(None, ann.uid()),
            format!("there is no group of local users {}", ann.uid()),
        ),
        (group(None, "ops"), "named by its uid".into()),
    ];
    let rules = |id: &str| format!("{RULES}?deny_rule_id={id}");
    let count = async || {
        let kept = |what| Prefix::new("iam", ["orgs", "acme", what]).unwrap();
        let all = ["bindings", "projects", "denyrules", "eligible"].map(kept);
        s.e.store.read_prefixes(&all).await.unwrap().0.len()
    };
    let before = count().await;
    for (who, why) in refused {
        for uri in [ACME, WEB] {
            let said = s.refuses(uri, gives("viewer", who.clone())).await;
            assert!(said.contains(&why), "{uri}: {said}");
        }
        let carl = json!({"kind": "user", "provider": "idp", "id": "carl"});
        for (asks, approves) in [(&who, &carl), (&carl, &who)] {
            for on in [all_of("acme"), json!(node(&web()))] {
                let eligible = lets_ask(on, "viewer", asks.clone(), approves.clone());
                let said = s.refuses(ELIGIBLE, eligible).await;
                assert!(said.contains(&why), "{said}");
            }
        }
        let one = [who];
        let everyone = [json!({"kind": "all"})];
        for rule in [rule("acme", &one, &[]), rule("acme", &everyone, &one)] {
            let said = s.refuses(&rules("r"), rule).await;
            assert!(said.contains(&why), "{said}");
        }
    }
    assert_eq!(count().await, before);

    let applies = json!({"applies": true, "user_name": "ann"});
    let is_off = json!({"applies": false, "reason": "user_disabled", "user_name": "bob"});
    for uri in [ACME, WEB] {
        let made = s.gives(uri, "viewer", local(None, ann.uid())).await;
        assert_eq!(made["spec"]["principal"]["provider_uid"], json!(s.e.acme));
        assert_eq!(made["status"], applies, "{made}");
        let one = format!("{uri}/{}", made["metadata"]["uid"].as_str().unwrap());
        let one = s.e.done("GET", &one, json!(null)).await;
        assert_eq!(one["status"], applies, "{one}");
        let made = s.gives(uri, "viewer", local(None, off.uid())).await;
        assert_eq!(made["status"], is_off, "{made}");
        // It is already given, as one to anybody else.
        let twice = gives("viewer", local(None, ann.uid()));
        assert_eq!(s.e.by_key("POST", uri, twice).await.0, 409);
    }
    let mut eligible = Vec::new();
    for on in [all_of("acme"), json!(node(&web()))] {
        for (asks, approves) in [(&ann, &off), (&off, &ann)] {
            let (asks, approves) = (local(None, asks.uid()), local(None, approves.uid()));
            let body = lets_ask(on.clone(), "viewer", asks, approves);
            let made = s.e.done("POST", ELIGIBLE, body).await;
            let spec = &made["spec"];
            for who in [&spec["principal"], &spec["approvers"][0]] {
                assert_eq!(who["provider_uid"], json!(s.e.acme), "{made}");
            }
            let status = &made["status"];
            let said = (&status["principal"], &status["approvers"][0]);
            let is_hers = spec["principal"]["id"] == json!(ann.uid());
            let want = match is_hers {
                true => (&applies, &is_off),
                false => (&is_off, &applies),
            };
            assert_eq!(said, want, "{made}");
            let one = format!("{ELIGIBLE}/{}", made["metadata"]["uid"].as_str().unwrap());
            let part = if is_hers {
                "/principal"
            } else {
                "/approvers/0"
            };
            eligible.push((one, format!("/status{part}")));
        }
    }
    let about = rule("acme", &[local(None, ann.uid())], &[local(None, off.uid())]);
    let made = s.e.done("POST", &rules("both"), about).await;
    for of in ["principals", "except"] {
        let uid = &made["spec"][of][0]["provider_uid"];
        assert_eq!(*uid, json!(s.e.acme), "{made}");
    }
    // The rule holds for her, who could change it otherwise.
    s.e.done("POST", NEW_NETWORK, network()).await;
    s.gives(WEB, "editor", local(None, ann.uid())).await;
    let session = s.session_of(&ann).await;
    assert_eq!(s.get(NETWORK, &session).await.0, 200);
    assert_eq!(s.change_network(&session).await.0, 403);
    s.e.done("DELETE", &format!("{RULES}/both"), json!({}))
        .await;
    assert_eq!(s.change_network(&session).await.0, 200);

    let status_of = async |uri: &str| {
        let all = s.e.done("GET", uri, json!(null)).await;
        let of_ann = |b: &&Value| {
            let spec = &b["spec"];
            spec["principal"]["id"] == json!(ann.uid()) && spec["role"] == "viewer"
        };
        let found = all["items"].as_array().unwrap().iter().find(of_ann);
        found.unwrap()["status"].clone()
    };
    let gone = json!({"applies": false, "reason": "user_gone"});
    // The name is the one that she has now, and nothing of it is kept in the role binding.
    let renamed = ann.renamed("anna", "Anna").unwrap().unwrap();
    let now = json!({"applies": true, "user_name": "anna"});
    for (value, status) in [
        (Some(renamed.encode().unwrap()), now),
        (Some(b"x".to_vec()), json!({})),
        (None, gone),
    ] {
        s.becomes(ann.uid(), value).await;
        for uri in [ACME, WEB] {
            assert_eq!(status_of(uri).await, status, "{uri}");
        }
        let all = s.e.done("GET", ELIGIBLE, json!(null)).await;
        let all = all["items"].as_array().unwrap();
        for (uri, part) in &eligible {
            let one = s.e.done("GET", uri, json!(null)).await;
            assert_eq!(one.pointer(part), Some(&status), "{one}");
            assert!(all.contains(&one), "{one}");
        }
    }
    s.end().await;
}

/// The platform's own organization has no local user to name, whichever organization names one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn system_has_no_local_user() {
    let s = SignedIn::new().await;
    let made = crate::ensure_platform_organization(&s.e.store).await;
    made.unwrap();
    let new = "/v1/orgs/system/projects?project_id=web";
    let project = s.e.done("POST", new, json!({"spec": {}})).await;
    let id = Uuid::now_v7();
    let own = "it has no local users";
    // Refused of any provider, before this one is looked at.
    let of_another = "neither the platform nor the platform's own organization, system, has such";
    let system_s = || local(Some("system"), id);
    for (uri, who, why) in [
        ("/v1/orgs/system/roleBindings", local(None, id), own),
        (
            "/v1/orgs/system/projects/web/roleBindings",
            local(None, id),
            own,
        ),
        (ACME, system_s(), of_another),
        (WEB, system_s(), of_another),
    ] {
        let said = s.refuses(uri, gives("viewer", who)).await;
        assert!(said.contains(why), "{uri}: {said}");
    }
    for (org, who, why) in [
        ("system", local(None, id), own),
        ("acme", system_s(), of_another),
    ] {
        let rules = format!("/v1/orgs/{org}/denyRules?deny_rule_id=r");
        let said = s.refuses(&rules, rule(org, &[who], &[])).await;
        assert!(said.contains(why), "{org}: {said}");
    }
    let zoe = json!({"kind": "user", "provider": "idp", "id": "zoe"});
    let about = lets_ask(all_of("system"), "viewer", local(None, id), zoe);
    let said = s.refuses("/v1/orgs/system/eligibilities", about).await;
    assert!(said.contains(own), "{said}");
    // None is made, so there is none to read or change.
    let users = |of: &str| format!("/v1/orgs/system/users{of}");
    let was = s.everything().await;
    let new = json!({"spec": {"display_name": "Ann"}});
    let (status, v) = s.e.by_key("POST", &users("?user_id=ann"), new).await;
    assert_eq!(status, 400, "{v}");
    assert!(message(&v).contains(own), "{v}");
    let (status, v) = s.e.by_key("GET", &users(""), Value::Null).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["items"], json!([]));
    let etag = json!({"etag": project["metadata"]["etag"]});
    for (method, uri, body) in [
        ("GET", users("/ann"), Value::Null),
        ("POST", users("/ann:disable"), json!({})),
        ("POST", users("/ann:enable"), etag),
        ("POST", users("/ann:revokeSessions"), json!({})),
        ("POST", users("/ann:rename"), json!({"name": "anna"})),
        ("POST", users("/ann:resetPasskeys"), json!({})),
        ("POST", users("/ann:removePasskey"), json!({"name": "a"})),
        ("PATCH", users("/ann"), json!({})),
        ("DELETE", users("/ann"), json!({})),
    ] {
        let (status, v) = s.e.by_key(method, &uri, body).await;
        assert_eq!(status, 404, "{method} {uri}: {v}");
    }
    assert_eq!(s.everything().await, was);
    s.end().await;
}

/// Of the delete of a user and a write that names them, whichever comes second is decided again: a user who
/// was there when the write read them, and is not when it is made, is not named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_and_a_naming_do_not_both_pass() {
    let mut s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    let seam = s.e.st.seam.clone();
    let new_rule = format!("{RULES}?deny_rule_id=r");
    let new_folder = "/v1/orgs/acme/folders?folder_id=eng";
    s.e.done("POST", new_folder, json!({"spec": {}})).await;
    let zoe = || json!({"kind": "user", "provider": "idp", "id": "zoe"});
    for (n, uri) in [
        ACME,
        "/v1/orgs/acme/folders/eng/roleBindings",
        WEB,
        &new_rule,
        ELIGIBLE,
        ELIGIBLE,
    ]
    .into_iter()
    .enumerate()
    {
        let ann = s.local_user("ann").await;
        s.e.st.seam = seam.clone();
        let held = s.held_after_reading_of(at_user(ann.uid()).leak());
        s.app = customers(&s.e.st, &s.keys);
        let who = local(None, ann.uid());
        let body = match n {
            0..=2 => gives("viewer", who),
            3 => rule("acme", &[who], &[]),
            4 => lets_ask(all_of("acme"), "viewer", who, zoe()),
            _ => lets_ask(json!(node(&web())), "viewer", zoe(), who),
        };
        let delete = async {
            held.until_entered(1).await;
            s.becomes(ann.uid(), None).await;
            // This read, and that of the next try.
            held.go.add_permits(2);
        };
        let ((status, _, v), ()) = tokio::join!(s.send(request("POST", uri, &ada, body)), delete);
        assert_eq!(status, 400, "{uri}: {v}");
        assert!(message(&v).contains("there is no local user"), "{uri}: {v}");
    }
    s.end().await;
}

/// Who names a local user of another organization, or a group of them, is not told whether they are there: one who
/// is, one who is disabled and one who never was are named alike, and the same is said of their role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_s_name_is_not_checked() {
    let s = SignedIn::agreed().await;
    let (ann, off) = (s.local_user("ann").await, s.local_user("bob").await);
    s.stores(&off.disabled().unwrap()).await;
    let these = [
        local(Some("acme"), ann.uid()),
        local(Some("acme"), off.uid()),
        local(Some("acme"), Uuid::now_v7()),
        group(Some("acme"), ann.uid()),
        group(Some("acme"), Uuid::now_v7()),
    ];
    for (n, who) in these.into_iter().enumerate() {
        let made = s.gives(PARTNERS, "viewer", who.clone()).await;
        assert_eq!(made["spec"]["principal"]["provider_uid"], json!(s.e.acme));
        let uid = made["metadata"]["uid"].as_str().unwrap();
        let one = format!("{PARTNERS}/{uid}");
        let read = s.e.done("GET", &one, json!(null)).await;
        for told in [&made, &read] {
            assert_eq!(told["status"], json!({"applies": true}), "{told}");
        }
        let rules = format!("/v1/orgs/partner/denyRules?deny_rule_id=r{n}");
        let about = rule("partner", &[who], &[]);
        s.e.done("POST", &rules, about).await;
    }
    for who in [group(Some("acme"), "ops"), local(Some("acme"), "ann")] {
        s.refuses(PARTNERS, gives("viewer", who)).await;
    }
    s.end().await;
}

/// A local user who is disabled, or gone, is no administrator that an organization is left with. One whose
/// record cannot be read does not count beside another either; their own role is not the last one to go, as
/// the record can be repaired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_user_is_no_administrator() {
    let s = SignedIn::new().await;
    let (ann, bob) = (s.local_user("ann").await, s.local_user("bob").await);
    let give = async |who: &LocalUser| {
        let made = s.gives(ACME, "admin", local(None, who.uid())).await;
        format!("{ACME}/{}", made["metadata"]["uid"].as_str().unwrap())
    };
    let of_ann = give(&ann).await;
    let mut of_bob = give(&bob).await;
    let takes = async |uri: &str| {
        let (status, v) = s.e.by_key("DELETE", uri, json!({})).await;
        (status.as_u16(), v["error"]["status"].clone())
    };
    let last = (409, json!("WOULD_LOCK_OUT"));
    let disabled = bob.disabled().unwrap().encode().unwrap();
    for (what, value) in [
        ("disabled", Some(disabled)),
        ("gone", None),
        ("unreadable", Some(b"x".to_vec())),
    ] {
        s.becomes(bob.uid(), value).await;
        assert_eq!(takes(&of_ann).await, last, "{what}");
        assert_eq!(takes(&of_bob).await.0, 200, "{what}");
        s.stores(&bob).await;
        of_bob = give(&bob).await;
    }
    // Either can go, and then not the other.
    assert_eq!(takes(&of_bob).await.0, 200);
    assert_eq!(takes(&of_ann).await, last);
    s.becomes(ann.uid(), Some(b"x".to_vec())).await;
    assert_eq!(takes(&of_ann).await, last);
    // Who is not there any more administers nothing.
    s.becomes(ann.uid(), None).await;
    assert_eq!(takes(&of_ann).await.0, 200);
    s.end().await;
}

/// With as many role bindings as an organization can have, each of another local user, all are listed, and the
/// one who is left as administrator is found among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn as_many_local_users_as_can_be_named_are_read() {
    let s = SignedIn::new().await;
    let ann = s.local_user("ann").await;
    let mut of_ann = String::new();
    for n in 0..MAX_ROLE_BINDINGS_PER_NODE {
        let who = if n == 100 { ann.uid() } else { Uuid::now_v7() };
        let id = Uuid::now_v7();
        let mut record = grant(id, &org(), Some(s.e.acme), "admin", &who.to_string());
        record["principal"]["provider"] = json!(LOCAL_PROVIDER);
        record["principal"]["provider_uid"] = json!(s.e.acme);
        s.e.put(&format!("iam/orgs/acme/bindings/{id}"), record)
            .await;
        if n == 100 {
            of_ann = format!("{ACME}/{id}");
        }
    }
    let (status, v) = s.e.by_key("DELETE", &of_ann, json!({})).await;
    assert_eq!(status, 409, "{v}");
    let all = s.e.done("GET", "/v1/orgs/acme/policy", json!(null)).await;
    let all = all["bindings"].as_array().unwrap();
    let applied = all.iter().filter(|b| b["status"]["applies"] == json!(true));
    assert_eq!(
        (all.len(), applied.count()),
        (MAX_ROLE_BINDINGS_PER_NODE, 1)
    );
    s.end().await;
}

/// What is told of a local user is what their own request gets, and who is disabled is told beside it. Whoever
/// is not there cannot be asked about, nor is a group said of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_told_of_a_local_user_is_what_their_own_request_gets() {
    let s = SignedIn::new().await;
    let user = s.local_user("ann").await;
    let ann = s.session_of(&user).await;
    let who = || local(None, user.uid());
    let as_own = async |method: &str| {
        let (permission, uri) = match method {
            "GET" => (LIST, NETWORKS),
            _ => (CREATE, NEW_NETWORK),
        };
        let (status, _, v) = s.send(request(method, uri, &ann, network())).await;
        let want = match status.as_u16() {
            // There since the first time.
            200 | 409 => "allowed",
            403 => "denied",
            other => unreachable!("{other}: {v}"),
        };
        let told = s.e.why(question(who(), permission, &web())).await;
        assert_eq!(told["access"], want, "{method}: {status} {v}, {told}");
        let principal = json!({
            "belongs": true, "disabled": false, "withheld": false, "groups_stated": true,
        });
        assert_eq!(told["principal"], principal);
        told
    };
    let both = async || [as_own("GET").await, as_own("POST").await].map(|t| t["access"].clone());
    assert_eq!(both().await, ["denied", "denied"]);
    s.gives(WEB, "viewer", who()).await;
    assert_eq!(both().await, ["allowed", "denied"]);
    let told = as_own("POST").await;
    assert_eq!(effects(&told), [("viewer", "role_lacks_permission")]);
    let status = json!({"applies": true, "user_name": "ann"});
    assert_eq!(told["role_bindings"][0]["role_binding"]["status"], status);
    assert_eq!(told["roles"], json!(["editor", "admin"]));
    s.gives(WEB, "editor", who()).await;
    assert_eq!(both().await, ["allowed", "allowed"]);
    let rules = "/v1/orgs/acme/denyRules?deny_rule_id=r";
    s.e.done("POST", rules, rule("acme", &[who()], &[])).await;
    assert_eq!(both().await, ["allowed", "denied"]);

    let asks = || question(who(), LIST, &web());
    s.stores(&user.disabled().unwrap()).await;
    assert!(ended(&s.get(NETWORKS, &ann).await));
    let told = s.e.why(asks()).await;
    assert_eq!(told["access"], "denied");
    let principal = json!({
        "belongs": false, "disabled": true, "withheld": false, "groups_stated": true,
    });
    assert_eq!(told["principal"], principal);
    assert_eq!(told["roles"], json!([]));
    assert_eq!(told["role_bindings"].as_array().unwrap().len(), 2, "{told}");
    for given in told["role_bindings"].as_array().unwrap() {
        let status = json!({"applies": false, "reason": "user_disabled", "user_name": "ann"});
        assert_eq!(given["role_binding"]["status"], status);
        assert_eq!(given["effect"], "not_applied");
    }
    s.stores(&user).await;
    let mut in_a_group = asks();
    in_a_group["groups"] = json!(["ops"]);
    let said = s.refuses(WHY, in_a_group).await;
    assert!(
        said.contains("the organization knows those of a local user"),
        "{said}"
    );
    for (body, why) in [
        (local(None, "ann"), "named by their uid"),
        (local(None, Uuid::now_v7()), "there is no local user"),
    ] {
        let why_not = s.refuses(WHY, question(body, LIST, &web())).await;
        assert!(why_not.contains(why), "{why_not}");
    }
    s.end().await;
}
