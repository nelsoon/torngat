//! The routes of an organization's eligibilities ([`crate::eligibilities`]), called as the users whom
//! they are for.

use torngat_api::access::MAX_ELIGIBILITIES_PER_ORGANIZATION;
use torngat_api::identity::Groups;
use torngat_store::Operation;

use super::grants::ACME;
use super::rule_routes::{get, why};
use super::*;

const ALL: &str = "/v1/orgs/acme/eligibilities";

fn of(id: &str) -> String {
    format!("{ALL}/{id}")
}

fn id_of(one: &Value) -> String {
    one["metadata"]["uid"].as_str().unwrap().to_owned()
}

fn person(id: &str) -> Value {
    json!({"kind": "user", "provider": "idp", "id": id})
}

fn group(id: &str) -> Value {
    json!({"kind": "group", "provider": "idp", "id": id})
}

/// Ann may ask for `role` on `on` for an hour, and Bob or who is in `ops` approves.
fn body(on: &Scope, role: &str) -> Value {
    json!({"node": node(on), "spec": {
        "role": role, "principal": person("ann"), "max_seconds": 3600,
        "approvers": [person("bob"), group("ops")],
    }})
}

fn post(body: Value) -> (&'static str, &'static str, Value) {
    ("POST", ALL, body)
}

fn delete(uri: &str) -> (&str, &str, Value) {
    ("DELETE", uri, json!({}))
}

impl Env {
    async fn put_eligible(&self, id: impl std::fmt::Display, value: Value) {
        self.put(&format!("iam/orgs/acme/eligible/{id}"), value)
            .await;
    }

    async fn stored_eligible(&self) -> usize {
        let prefix = given_on(&org(), "eligible").unwrap();
        self.store.list(&prefix, None, 1000).await.unwrap().len()
    }

    /// `id`, in the groups `groups`.
    fn in_groups(&self, id: &str, groups: &[&str]) -> As {
        let mut who = self.user(id);
        who.0.groups = Groups::Stated(groups.iter().map(|g| (*g).to_owned()).collect());
        who
    }
}

/// An administrator makes an eligibility, on the organization or on a project of it, and deletes it.
/// The server says whom it names, what it is on, who made it and that all of it counts. It gives
/// nothing: neither who may ask nor an approver has the role. An auditor reads all of them; nobody else
/// makes or deletes one, and a project's administrator neither. Each write moves the organization's
/// state key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eligibility_is_made_read_and_deleted() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.grant(&org(), "auditor", "aud").await;
    e.grant(&org(), "editor", "eddy").await;
    e.grant(&web(), "admin", "pat").await;
    for on in [org(), web()] {
        let before = e.state(&org()).await;
        let made = e.gets(e.user("ada"), post(body(&on, "admin")), 200).await;
        let after = e.state(&org()).await;
        assert_eq!(after.value, before.value);
        assert!(after.revision > before.revision);
        let (meta, spec) = (&made["metadata"], &made["spec"]);
        assert_eq!(meta["node"], json!(node(&on)));
        assert_eq!(meta["node_uid"], json!(uid(&e.store, &on).await));
        // The test signs every change with an administrator's key, which is not named.
        assert_eq!(meta["created_by"], "platform");
        assert_eq!(spec["principal"]["provider_uid"], json!(IDP));
        assert_eq!(spec["approvers"][1]["provider_uid"], json!(IDP));
        assert_eq!(
            (&spec["role"], &spec["max_seconds"]),
            (&json!("admin"), &json!(3600))
        );
        let counts = json!({"applies": true});
        let status = json!({"principal": counts, "approvers": [counts, counts]});
        assert_eq!(made["status"], status);

        let one = of(&id_of(&made));
        for who in ["ada", "aud"] {
            assert_eq!(e.gets(e.user(who), get(&one), 200).await, made);
            let all = e.gets(e.user(who), get(ALL), 200).await;
            assert_eq!(all, json!({"items": [made]}));
        }
        for who in ["ann", "bob", "aud", "eddy", "pat"] {
            e.gets(e.user(who), post(body(&web(), "viewer")), 403).await;
            e.gets(e.user(who), delete(&one), 403).await;
        }
        for who in [e.user("ann"), e.user("bob"), e.in_groups("x", &["ops"])] {
            e.gets(who, get(NETWORKS), 403).await;
        }
        e.gets(e.user("ada"), delete(&one), 200).await;
        for asked in [delete(&one), get(&one)] {
            e.gets(e.user("ada"), asked, 404).await;
        }
    }
    assert_eq!(e.stored_eligible().await, 0);
    e.store.shutdown().await.unwrap();
}

/// Whoever an eligibility names reads it without a permission, as who may ask or as an approver, by
/// their own identifier or by a group that they state; and of the others not even that they are there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_an_eligibility_names_reads_it() {
    let e = Env::new().await;
    let named = e.key_gets(post(body(&org(), "admin")), 200).await;
    let mut other = body(&web(), "viewer");
    other["spec"]["principal"] = group("dev");
    other["spec"]["approvers"] = json!([person("carl")]);
    let other = e.key_gets(post(other), 200).await;
    let (first, second) = (of(&id_of(&named)), of(&id_of(&other)));
    e.put_eligible("damaged", json!({})).await;
    let none = of(&Uuid::now_v7().to_string());
    for (who, sees) in [
        (e.user("ann"), vec![&named]),
        (e.user("bob"), vec![&named]),
        (e.in_groups("x", &["ops"]), vec![&named]),
        (e.user("carl"), vec![&other]),
        (e.in_groups("ann", &["dev"]), vec![&named, &other]),
        // In no group, as far as they say.
        (e.user("x"), vec![]),
        (e.in_groups("ops", &["ann", "bob"]), vec![]),
    ] {
        let all = e.gets(who.clone(), get(ALL), 200).await;
        assert_eq!(all, json!({ "items": sees }));
        for (uri, one) in [(&first, &named), (&second, &other)] {
            let status = if sees.contains(&one) { 200 } else { 403 };
            e.gets(who.clone(), get(uri), status).await;
        }
        let refused = e.gets(who.clone(), get(&none), 403).await;
        assert_eq!(e.gets(who, get(&of("damaged")), 403).await, refused);
    }
    // Of another provider, and of another organization, the same identifier is somebody else.
    let mut theirs = provider(&org(), Uuid::from_u128(77));
    theirs["metadata"]["name"] = json!("second");
    e.put("iam/orgs/acme/providers/second", theirs).await;
    let mut elsewhere = e.user("ann");
    elsewhere.0.provider_uid = Uuid::from_u128(77);
    let all = e.gets(elsewhere, get(ALL), 200).await;
    assert_eq!(all, json!({"items": []}));
    e.gets(As::of(Uuid::from_u128(78), "ann"), get(ALL), 403)
        .await;
    e.store.shutdown().await.unwrap();
}

/// A page of who lacks the permission has all of those that name them that fit, and says that more
/// follow only when one more names them. So no token names another's, nor says that there is one: it
/// would tell its id, when it was made and how many there are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_tells_nothing_of_what_names_somebody_else() {
    let e = Env::new().await;
    let make = async |who: &str, role: &str| {
        let mut asked = body(&org(), role);
        asked["spec"]["principal"] = person(who);
        e.key_gets(post(asked), 200).await
    };
    make("zoe", "viewer").await;
    let first = make("ann", "viewer").await;
    make("zoe", "editor").await;
    let second = make("ann", "editor").await;
    let last = make("zoe", "admin").await;
    let page = async |who: &str, size: usize, after: Option<&str>| {
        let after = after.map_or_else(String::new, |t| format!("&page_token={t}"));
        let uri = format!("{ALL}?page_size={size}{after}");
        e.gets(e.user(who), get(&uri), 200).await
    };
    let with_next = json!({"items": [first], "next_page_token": id_of(&first)});
    assert_eq!(page("ann", 1, None).await, with_next);
    let next = page("ann", 1, Some(&id_of(&first))).await;
    assert_eq!(next, json!({"items": [second]}));
    for size in [2, 3, 1000] {
        let all = json!({"items": [first, second]});
        assert_eq!(page("ann", size, None).await, all, "{size}");
    }
    let nothing = json!({"items": []});
    assert_eq!(page("ann", 1, Some(&id_of(&last))).await, nothing);
    assert_eq!(page("x", 1, None).await, nothing);
    e.store.shutdown().await.unwrap();
}

/// Who may not list them all and gets theirs was refused nothing, so the count of those who were does
/// not have them; who asks for one that does not name them was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_of_one_s_own_is_no_refused_request() {
    let e = Env::new().await;
    let made = e.key_gets(post(body(&org(), "viewer")), 200).await;
    let refused = || e.st.places.denied_so_far();
    e.gets(e.user("ann"), get(ALL), 200).await;
    e.gets(e.user("ann"), get(&of(&id_of(&made))), 200).await;
    assert_eq!(refused(), 0);
    e.gets(e.user("x"), get(&of(&id_of(&made))), 403).await;
    assert_eq!(refused(), 1);
    e.store.shutdown().await.unwrap();
}

/// Whoever makes an eligibility holds all of its role in its place, as whoever gives the role: on the
/// organization, or on the project that it is on. To be let make eligibilities is not enough, nor is it
/// without being let give roles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eligibility_is_made_by_who_holds_its_role() {
    let e = Env::new().await;
    let makes = ["iam.eligibilities.create", "iam.roleBindings.create"];
    e.role("maker", 41, &makes).await;
    for who in ["mia", "max"] {
        e.give_own(ACME, "maker", who).await;
    }
    e.role("half", 43, &makes[..1]).await;
    e.give_own(ACME, "half", "hal").await;
    e.grant(&org(), "viewer", "hal").await;
    let v = e.gets(e.user("hal"), post(body(&org(), "viewer")), 403);
    let lacks = v.await["error"]["details"][0]["permission"].clone();
    assert_eq!(lacks, "iam.roleBindings.create");
    e.grant(&org(), "viewer", "max").await;
    e.grant(&web(), "editor", "max").await;
    for (who, on, role, status) in [
        ("mia", org(), "viewer", 403),
        ("mia", web(), "viewer", 403),
        ("max", org(), "viewer", 200),
        ("max", org(), "editor", 403),
        ("max", web(), "editor", 200),
        ("max", web(), "admin", 403),
    ] {
        let before = e.stored_eligible().await;
        let v = e.gets(e.user(who), post(body(&on, role)), status).await;
        let made = usize::from(status == 200);
        assert_eq!(e.stored_eligible().await, before + made);
        if status == 403 {
            let lacks = &v["error"]["details"][0];
            assert_ne!(lacks["permission"], "iam.eligibilities.create", "{v}");
        }
    }
    // The organization's own role, by its uid.
    let mut own = body(&web(), "maker");
    own["spec"]["role_owner"] = json!("organization");
    let made = e.gets(e.user("mia"), post(own.clone()), 200).await;
    assert_eq!(made["spec"]["role_uid"], json!(Uuid::from_u128(41)));
    // Made again under its name, it is another role.
    e.role("maker", 42, &makes).await;
    let one = of(&id_of(&made));
    let now = e.key_gets(get(&one), 200).await;
    let replaced = json!({"applies": false, "reason": "role_replaced"});
    assert_eq!(now["status"]["principal"], replaced);
    assert_eq!(now["status"]["approvers"][0], json!({"applies": true}));
    e.store.shutdown().await.unwrap();
}

/// A deny rule on a project that takes the making of eligibilities away there does so for one on that
/// project, whoever holds its role, and not for one on the organization. So does a rule about giving
/// roles, which says nothing of eligibilities; on the organization it holds everywhere in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_on_a_project_refuses_an_eligibility_there() {
    for permission in ["iam.eligibilities.create", "iam.roleBindings.create"] {
        let e = Env::new().await;
        e.grant(&org(), "admin", "ada").await;
        let rule = async |name: &str, on: Scope| {
            let rule = json!({"node": node(&on), "spec": {
                "principals": [{"kind": "all"}], "permissions": [permission],
            }});
            let uri = format!("/v1/orgs/acme/denyRules?deny_rule_id={name}");
            e.key_gets(("POST", &uri, rule), 200).await;
        };
        let makes = async |on: Scope, role: &str, status: u16| {
            let v = e.gets(e.user("ada"), post(body(&on, role)), status).await;
            if status == 403 {
                let lacks = &v["error"]["details"][0]["permission"];
                assert_eq!(*lacks, permission, "{v}");
            }
        };
        rule("there", web()).await;
        makes(web(), "viewer", 403).await;
        makes(org(), "viewer", 200).await;
        rule("everywhere", org()).await;
        makes(org(), "editor", 403).await;
        e.store.shutdown().await.unwrap();
    }
}

/// One that lets the same person or group ask for the same role in the same place is refused, whoever
/// approves and for however long, and the one there is named to who may list them. Another role, place or
/// person is another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eligibility_is_not_made_twice() {
    let e = Env::new().await;
    e.role(
        "maker",
        41,
        &["iam.eligibilities.create", "iam.roleBindings.create"],
    )
    .await;
    e.give_own(ACME, "maker", "max").await;
    e.grant(&org(), "admin", "ada").await;
    e.grant(&org(), "viewer", "max").await;
    let made = e
        .gets(e.user("ada"), post(body(&org(), "viewer")), 200)
        .await;
    let mut again = body(&org(), "viewer");
    again["spec"]["max_seconds"] = json!(300);
    again["spec"]["approvers"] = json!([person("carl")]);
    for (who, told) in [("ada", true), ("max", false)] {
        let v = e.gets(e.user(who), post(again.clone()), 409).await;
        assert_eq!(v["error"]["status"], "ALREADY_EXISTS");
        let same = r#"user "ann" of idp for the role viewer"#;
        assert!(why(&v).contains(same), "{v}");
        assert_eq!(why(&v).contains(&id_of(&made)), told, "{v}");
    }
    let mut to_group = again;
    to_group["spec"]["principal"] = group("ann");
    for other in [body(&org(), "editor"), body(&web(), "viewer"), to_group] {
        e.gets(e.user("ada"), post(other), 200).await;
    }
    e.gets(e.user("ada"), delete(&of(&id_of(&made))), 200).await;
    e.gets(e.user("ada"), post(body(&org(), "viewer")), 200)
        .await;
    e.store.shutdown().await.unwrap();
}

/// An eligibility on a folder is made by who administers the organization and may give the role on the folder. No
/// role on the folder is enough: neither makes one there who has `admin` on it or above it. A deny rule that
/// keeps somebody from giving roles keeps them from this. A second one of the same is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eligibility_takes_a_folder() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    e.grant(&org(), "admin", "ruth").await;
    let folders = "/v1/orgs/acme/folders";
    for new in ["?folder_id=eng", "?folder_id=team&parent=eng"] {
        let new = format!("{folders}{new}");
        e.key_gets(("POST", &new, json!({"spec": {}})), 200).await;
    }
    let pat = json!({"spec": {"role": "admin", "principal": person("pat")}});
    let on_eng = format!("{folders}/eng/roleBindings");
    e.key_gets(("POST", &on_eng, pat), 200).await;
    let mut asked = body(&org(), "admin");
    asked["node"] = json!({"kind": "folder", "org": "acme", "folder": "team"});
    e.gets(e.user("pat"), post(asked.clone()), 403).await;

    let before = e.state(&org()).await;
    let made = e.gets(e.user("ada"), post(asked.clone()), 200).await;
    assert!(e.state(&org()).await.revision > before.revision);
    let team = e.key_gets(get(&format!("{folders}/team")), 200).await;
    assert_eq!(made["metadata"]["node"], asked["node"]);
    assert_eq!(made["metadata"]["node_uid"], team["metadata"]["uid"]);
    assert_eq!(made["status"]["principal"], json!({"applies": true}));
    let one = of(&id_of(&made));
    assert_eq!(e.gets(e.user("ada"), get(&one), 200).await, made);
    let v = e.gets(e.user("ada"), post(asked.clone()), 409).await;
    assert!(why(&v).contains("in the same place"), "{v}");
    // The same on the folder above is another.
    asked["node"]["folder"] = json!("eng");
    e.gets(e.user("ada"), post(asked.clone()), 200).await;

    let spec = json!({"principals": [person("ruth")], "permissions": ["iam.roleBindings.create"]});
    let rule = json!({"node": node(&org()), "spec": spec});
    let rules = "/v1/orgs/acme/denyRules?deny_rule_id=none";
    e.key_gets(("POST", rules, rule), 200).await;
    asked["spec"]["role"] = json!("viewer");
    e.gets(e.user("ruth"), post(asked.clone()), 403).await;
    e.gets(e.user("ada"), post(asked), 200).await;
    e.gets(e.user("ada"), delete(&one), 200).await;
    e.store.shutdown().await.unwrap();
}

/// What an eligibility cannot say, or who is not there to be named, is refused, whoever asks, and
/// nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eligibility_is_made_only_of_what_there_is() {
    let e = Env::new().await;
    e.disabled_provider().await;
    let with = |at: &str, to: Value| {
        let mut v = body(&org(), "viewer");
        *v.pointer_mut(at).unwrap() = to;
        v
    };
    let of_provider = |name: &str| json!({"kind": "user", "provider": name, "id": "ann"});
    let mut guest = person("ann");
    guest["organization"] = json!("partner");
    let mut own_role = body(&org(), "viewer");
    own_role["spec"]["role_owner"] = json!("organization");
    let folder = |org: &str| json!({"kind": "folder", "org": org, "folder": "eng"});
    let project =
        |org: &str, project: &str| json!({"kind": "project", "org": org, "project": project});
    for (asked, status, says) in [
        (with("/node", folder("acme")), 404, "orgs/acme/folders/eng"),
        (
            with("/node", folder("umbrella")),
            400,
            "not in this organization",
        ),
        (
            with("/node", json!({"kind": "platform"})),
            400,
            "organization or a project",
        ),
        (
            with("/node", project("umbrella", "web")),
            400,
            "not in this organization",
        ),
        (
            with("/node", project("acme", "none")),
            404,
            "orgs/acme/projects/none",
        ),
        (
            with("/spec/principal", of_provider("none")),
            400,
            "no identity provider none",
        ),
        (
            with("/spec/approvers/0", of_provider("off")),
            400,
            "provider off is disabled",
        ),
        (
            with("/spec/principal", guest),
            400,
            "of the organization itself",
        ),
        (with("/spec/approvers", json!([])), 400, "1 to 8 approvers"),
        (
            with("/spec/approvers", json!([person("ann")])),
            400,
            "name another approver",
        ),
        (
            with("/spec/max_seconds", json!(86_401)),
            400,
            "300 to 86400 seconds",
        ),
        (with("/spec/role", json!("none")), 400, "none"),
        (own_role, 400, "viewer"),
    ] {
        let v = e.key_gets(post(asked), status).await;
        assert!(why(&v).contains(says), "{says}: {v}");
    }
    let bot = json!({"kind": "service_account", "account": "bot",
        "owner": {"kind": "organization", "org": "acme"}});
    e.key_gets(post(with("/spec/principal", bot)), 400).await;
    assert_eq!(e.stored_eligible().await, 0);
    e.store.shutdown().await.unwrap();
}

/// There are never more than an organization can have, one that cannot be read counted: of two that
/// would be the last, made at once, one is; and one that found room, and is overtaken, is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_eligibility_count_is_exact() {
    let e = Env::new().await;
    for i in 1..MAX_ELIGIBILITIES_PER_ORGANIZATION {
        e.put_eligible(format!("e{i:03}"), json!({})).await;
    }
    let make = async |role: &str| {
        let made = e.call(Roles::default(), "POST", ALL, body(&org(), role));
        made.await.0
    };
    let (a, b) = tokio::join!(make("viewer"), make("editor"));
    let mut both = [a, b];
    both.sort();
    assert_eq!(both, [StatusCode::OK, StatusCode::BAD_REQUEST]);
    assert_eq!(
        e.stored_eligible().await,
        MAX_ELIGIBILITIES_PER_ORGANIZATION
    );
    e.key_gets(delete(&of("e001")), 200).await;
    // Read again once the request was decided with what it gives: what it goes on from has room.
    let (reached, go) = e.store.pause_after_next_get(state_key(&org()).unwrap());
    let overtakes = async {
        reached.await.unwrap();
        assert_eq!(make("admin").await, StatusCode::OK);
        drop(go);
    };
    let asked = post(body(&web(), "viewer"));
    let (status, said) = e.call_beside(Roles::default(), asked, overtakes).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");
    assert_eq!(
        e.stored_eligible().await,
        MAX_ELIGIBILITIES_PER_ORGANIZATION
    );
    e.store.shutdown().await.unwrap();
}

/// One that cannot be read is listed by its id, with nothing else of it, and is deleted by it. One whose
/// provider is disabled or gone, or whose project is another one now, says so, and stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eligibility_says_who_does_not_count() {
    let e = Env::new().await;
    e.put_eligible("damaged", json!({"v": 2})).await;
    let damaged = e.key_gets(get(&of("damaged")), 200).await;
    let unreadable = json!({"applies": false, "reason": "unreadable"});
    let status = json!({"principal": unreadable, "approvers": []});
    assert_eq!(
        damaged,
        json!({"metadata": {"uid": "damaged"}, "status": status})
    );
    let all = e.key_gets(get(ALL), 200).await;
    assert_eq!(all, json!({"items": [damaged]}));
    e.key_gets(delete(&of("damaged")), 200).await;

    let made = e.key_gets(post(body(&web(), "viewer")), 200).await;
    let one = of(&id_of(&made));
    let at = format!("iam/orgs/acme/eligible/{}", id_of(&made));
    let mut stored: Value = serde_json::from_slice(&e.raw(&at).await.value).unwrap();
    let off = e.disabled_provider().await;
    stored["spec"]["approvers"][0]["provider_uid"] = json!(off);
    stored["spec"]["approvers"][1]["provider_uid"] = json!(Uuid::from_u128(76));
    stored["node_uid"] = json!(Uuid::from_u128(75));
    e.put(&at, stored).await;
    let reasons = |v: &Value| {
        let status = &v["status"];
        let of = |v: &Value| (v["applies"].clone(), v["reason"].clone());
        let approvers = status["approvers"].as_array().unwrap().iter().map(of);
        [of(&status["principal"])]
            .into_iter()
            .chain(approvers)
            .collect::<Vec<_>>()
    };
    let now = e.key_gets(get(&one), 200).await;
    let no = |why: &str| (json!(false), json!(why));
    let want = [
        no("another_incarnation"),
        no("provider_disabled"),
        no("provider_gone"),
    ];
    assert_eq!(reasons(&now), want);
    e.key_gets(delete(&one), 200).await;
    e.store.shutdown().await.unwrap();
}

/// Under a suspension an eligibility is read and deleted, which only takes access away, and none is made; under
/// one of a project alone, or while that is being deleted, none on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eligibility_is_deleted_past_a_suspension_and_not_made() {
    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let made = e.gets(e.user("ada"), post(body(&org(), "viewer")), 200);
    let made = made.await;
    e.suspension_to(&org(), "changes").await;
    let one = of(&id_of(&made));
    let refused = e.gets(e.user("ada"), post(body(&org(), "viewer")), 403);
    assert_eq!(refused.await["error"]["details"][0]["reason"], "SUSPENDED");
    assert_eq!(e.gets(e.user("ann"), get(&one), 200).await, made);
    e.gets(e.user("ada"), delete(&one), 200).await;
    e.store.shutdown().await.unwrap();

    let e = Env::new().await;
    e.grant(&org(), "admin", "ada").await;
    let suspension = e.suspension_to(&web(), "changes").await;
    let refused = e.gets(e.user("ada"), post(body(&web(), "viewer")), 403);
    assert_eq!(refused.await["error"]["details"][0]["reason"], "SUSPENDED");
    e.gets(e.user("ada"), post(body(&org(), "viewer")), 200)
        .await;
    e.resume(&suspension).await;
    let deleting = torngat_api::tenancy::StateKey {
        uid: uid(&e.store, &web()).await,
        state: torngat_api::tenancy::State::Deleting(time::OffsetDateTime::UNIX_EPOCH),
    };
    let state = state_key(&web()).unwrap();
    e.put_raw(state.as_str(), deleting.encode().unwrap()).await;
    let refused = e.gets(e.user("ada"), post(body(&web(), "viewer")), 400);
    assert!(why(&refused.await).contains("being deleted"));
    assert_eq!(e.stored_eligible().await, 1);
    e.store.shutdown().await.unwrap();
}

/// A role is given up between the decision and the write: the eligibility is not made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eligibility_racing_the_loss_of_its_maker_s_role_is_refused() {
    for on in [org(), web()] {
        let e = Env::new().await;
        let makes = ["iam.eligibilities.create", "iam.roleBindings.create"];
        e.role("maker", 41, &makes).await;
        e.give_own(ACME, "maker", "max").await;
        let key = e.grant(&on, "editor", "max").await;
        // Read again once the request was decided with what it gives.
        let (reached, go) = e.store.pause_after_next_get(state_key(&org()).unwrap());
        let lost = async {
            reached.await.unwrap();
            e.moves(&on, vec![Operation::Delete { key: at(&key) }])
                .await;
            drop(go);
        };
        let asked = post(body(&on, "editor"));
        let (status, said) = e.call_beside(e.user("max"), asked, lost).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{on:?}: {said}");
        assert_eq!(e.stored_eligible().await, 0);
        e.store.shutdown().await.unwrap();
    }
}
