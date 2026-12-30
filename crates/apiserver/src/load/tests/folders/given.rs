//! The role bindings of a folder (#559) through its routes: who gives and takes a role there, what it is
//! good for, what its policy says, and what is not deleted while one names it.

use super::super::accounts::acme_s;
use super::super::conditions::open;
use super::super::conditions::saved::knows_tags;
use super::super::custom::{READS, give_own};
use super::super::custom_routes::{NEW_OPS, OPS, refused};
use super::super::suspension::LEVELS;
use super::super::grants::give;
use super::super::tags::{ENV, KEYS, PROD, env_key};
use super::*;

const FOLDERS: &str = "/v1/orgs/acme/folders";

/// The role bindings of `folder`.
fn on(folder: &str) -> String {
    format!("{FOLDERS}/{folder}/roleBindings")
}

fn no_body() -> Value {
    json!({})
}

impl Env {
    /// Gives a role on `folder` as `body` says, by the administrator's key: the address of the role
    /// binding.
    async fn given_in(&self, folder: &str, body: Value) -> String {
        let all = on(folder);
        let made = self.done("POST", &all, body).await;
        assert_eq!(made["metadata"]["node"], json!(super::folder(folder)));
        format!("{all}/{}", made["metadata"]["uid"].as_str().unwrap())
    }

    /// The status of `who`'s try to give `role` on the node whose role bindings are at `all`.
    async fn tries(&self, who: &str, all: &str, role: &str) -> u16 {
        let ask = ("POST", all, give(role, "user", "new"));
        self.says(self.user(who), ask).await.0.as_u16()
    }

    /// The id of each role binding at `all`, and of whom it names.
    async fn ids_on(&self, all: &str) -> Vec<(String, String)> {
        let v = self.done("GET", all, no_body()).await;
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        let items = v["items"].as_array().unwrap().iter();
        let ids = items.map(|b| {
            (
                text(&b["metadata"]["uid"]),
                text(&b["spec"]["principal"]["id"]),
            )
        });
        ids.collect()
    }

    /// The policy of the folder `of`, for `who`: on which node each role binding is and who has it, and whether
    /// something is hidden.
    async fn policy_of(
        &self,
        who: impl Evaluator + 'static,
        of: &str,
    ) -> (Vec<(String, String)>, bool) {
        let uri = format!("{FOLDERS}/{of}/policy");
        let (status, v) = self.says(who, ("GET", &uri, no_body())).await;
        assert_eq!(status, 200, "{v}");
        let policy: Policy = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(policy.node, folder(of));
        let all = v["bindings"].as_array().unwrap().iter();
        let all = all.zip(&policy.bindings).map(|(shown, b)| {
            assert_eq!(b.status.applies, Some(true), "{shown}");
            let id = shown["spec"]["principal"]["id"].as_str().unwrap();
            (b.metadata.node.to_string(), id.to_owned())
        });
        let mut all: Vec<_> = all.collect();
        all.sort();
        (all, policy.inherited_hidden)
    }
}

/// A role given on a folder counts in the folders and the projects below it from the next request on, is
/// read back as it was given, and is taken away again. What is done moves the folder's state key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_given_and_taken_away_on_a_folder() {
    let e = Env::new().await;
    e.in_folders(&["eng", "team"]).await;
    e.new_folder("ops", None).await;
    assert_eq!(e.reads_networks("vera").await, 403);
    let state = async || e.raw(&state_at("eng")).await;
    let before = state().await;
    let one = e.given_in("eng", give("viewer", "user", "vera")).await;
    let after = state().await;
    assert_eq!(before.value, after.value);
    assert!(after.revision > before.revision);
    assert_eq!(e.reads_networks("vera").await, 200);

    let read = e.done("GET", &one, no_body()).await;
    assert_eq!(read["status"], json!({"applies": true}));
    let all = e.done("GET", &on("eng"), no_body()).await;
    assert_eq!(all["items"], json!([read]));
    for other in ["team", "ops"] {
        let all = e.done("GET", &on(other), no_body()).await;
        assert_eq!(all["items"], json!([]), "{other}");
        let there = one.replace("/eng/", &format!("/{other}/"));
        for method in ["GET", "DELETE"] {
            let (status, _) = e.by_key(method, &there, no_body()).await;
            assert_eq!(status, 404, "{method} {there}");
        }
    }
    let (status, v) = e
        .by_key("POST", &on("eng"), give("viewer", "user", "vera"))
        .await;
    assert_eq!(status, 409, "{v}");
    let (status, _) = e
        .by_key("POST", &on("none"), give("viewer", "user", "vera"))
        .await;
    assert_eq!(status, 404);

    e.done("DELETE", &one, no_body()).await;
    assert!(state().await.revision > after.revision);
    assert_eq!(e.reads_networks("vera").await, 403);
    e.store.shutdown().await.unwrap();
}

/// Whoever is `admin` on a folder gives roles on it and on all below it, and nowhere else: not on the
/// folder it is in, beside it or on the organization. Who holds less gives none there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_s_administrator_gives_roles_below_it_alone() {
    let e = Env::new().await;
    e.in_folders(&["eng", "team"]).await;
    e.new_folder("ops", None).await;
    e.grant_in("eng", "admin", "ada", None).await;
    e.grant_in("team", "admin", "tom", None).await;
    e.grant_in("eng", "editor", "eddy", None).await;
    e.grant_in("eng", "auditor", "olga", None).await;
    let (acme, web) = (super::super::grants::ACME, super::super::grants::WEB);
    for (who, all, want) in [
        ("ada", &on("eng")[..], 200),
        ("ada", &on("team"), 200),
        ("ada", web, 200),
        ("ada", &on("ops"), 403),
        ("ada", acme, 403),
        ("tom", &on("team"), 409),
        ("tom", &on("eng"), 403),
        ("tom", acme, 403),
        ("eddy", &on("eng"), 403),
        ("eddy", web, 403),
        ("olga", &on("eng"), 403),
        ("nobody", &on("eng"), 403),
    ] {
        assert_eq!(e.tries(who, all, "viewer").await, want, "{who} on {all}");
    }
    for (who, of, want) in [
        ("olga", "eng", 200),
        ("olga", "team", 200),
        ("olga", "ops", 403),
        ("tom", "eng", 403),
        ("eddy", "eng", 403),
    ] {
        for uri in [on(of), format!("{FOLDERS}/{of}/policy")] {
            assert_eq!(
                e.status(e.user(who), "GET", &uri).await,
                want,
                "{who} {uri}"
            );
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A role on the folder above that is taken away while its holder gives one below it, after whichever read
/// of the request, lets them give none; nor is one given on a folder that a delete took meanwhile. While
/// a folder is being deleted a role on it can be taken away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_on_a_folder_is_not_given_on_an_old_decision() {
    let mut e = Env::new().await;
    e.in_folders(&["eng", "team"]).await;
    let of_tom = e.grant_in("team", "viewer", "tom", None).await;
    let (all, state_key) = (on("team"), state_at("team"));
    let was = e.value(&state_key).await.unwrap();
    let uid = StateKey::decode(TenancyKind::Folder, &was).unwrap().uid;
    let marked = state_of(uid, Life::Deleting(time::OffsetDateTime::now_utc()));
    let seam = e.st.seam.clone();
    for (is_taken, want) in [(true, 403), (false, 400)] {
        let mut after = 1;
        loop {
            e.put_raw(&state_key, was.clone()).await;
            let of_ada = e.grant_in("eng", "admin", "ada", None).await;
            let taken = e.revoke_in("eng", &of_ada).await;
            let mut then = vec![Vec::new(); after - 1];
            then.push(match is_taken {
                true => taken.clone(),
                false => vec![put(&state_key, marked.clone())],
            });
            let between = Between::new(&e.store, then);
            e.st.seam = seam.clone().with_read_index(between.clone());
            let status = e.tries("ada", &all, "viewer").await;
            let reads = between.reads();
            e.st.seam = seam.clone();
            if reads < after {
                break;
            }
            assert_eq!(status, want, "after read {after} of {reads}");
            e.writes(taken).await;
            after += 1;
        }
        // Those of the decision, and what the change rests on.
        assert!(after > 3, "{after}");
        for (id, _) in e.ids_on(&all).await.iter().filter(|(_, who)| who == "new") {
            e.done("DELETE", &format!("{all}/{id}"), no_body()).await;
        }
    }
    e.put_raw(&state_key, marked).await;
    let given = e.by_key("POST", &all, give("viewer", "user", "new")).await;
    assert_eq!(given.0, 400, "{}", given.1);
    let of_tom = of_tom.rsplit('/').next().unwrap();
    e.done("DELETE", &format!("{all}/{of_tom}"), no_body())
        .await;
    assert!(e.ids_on(&all).await.is_empty());
    e.store.shutdown().await.unwrap();
}

/// The policy of a folder has what is on it and on each node above it, also for the administrator's key
/// and the super admin, whose decisions read no folder; what is below it or beside it is not there.
/// Who may not list above is told only that something can be there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_of_a_folder_has_what_counts_on_it() {
    let e = Env::new().await;
    let (_, account) = e.super_admin().await;
    let account = || As::super_admin(e.acme, account.uid());
    e.in_folders(&["eng", "team", "core"]).await;
    e.new_folder("ops", None).await;
    e.grant(&org(), "viewer", "olga").await;
    e.grant(&web(), "viewer", "vic").await;
    for (of, id) in [
        ("eng", "ada"),
        ("team", "tom"),
        ("core", "cy"),
        ("ops", "o"),
    ] {
        e.grant_in(of, "admin", id, None).await;
    }
    let is_on = |of: Node, id: &str| (of.to_string(), id.to_owned());
    let olga = is_on(node(&org()), "olga");
    let ada = is_on(folder("eng"), "ada");
    let tom = is_on(folder("team"), "tom");
    for (of, want) in [
        ("eng", vec![olga.clone(), ada.clone()]),
        ("team", vec![olga.clone(), ada.clone(), tom.clone()]),
    ] {
        let want = (want, false);
        assert_eq!(e.policy_of(Roles::default(), of).await, want, "{of}");
        assert_eq!(e.policy_of(account(), of).await, want, "{of}");
    }
    let (own, hidden) = (vec![tom.clone()], true);
    assert_eq!(e.policy_of(e.user("tom"), "team").await, (own, hidden));
    let both = (vec![ada, tom], true);
    assert_eq!(e.policy_of(e.user("ada"), "team").await, both);

    // Not one that leaves out what is above, when it cannot be told.
    let was = e.value(TREE).await.unwrap();
    e.put_raw(TREE, b"[]".to_vec()).await;
    let uri = format!("{FOLDERS}/team/policy");
    assert_eq!(e.status(Roles::default(), "GET", &uri).await, 503);
    assert_eq!(e.status(account(), "GET", &uri).await, 503);
    e.put_raw(TREE, was).await;
    let none = format!("{FOLDERS}/none/policy");
    assert_eq!(e.status(Roles::default(), "GET", &none).await, 404);
    e.store.shutdown().await.unwrap();
}

/// What a role binding on a folder names is not deleted, as with one on the organization or a project: a
/// provider, a role of the organization's own, a tag key and its value. The refusal says which role
/// binding it is, and without that one they go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_role_binding_on_a_folder_names_is_not_deleted() {
    let e = Env::new().await;
    e.in_folders(&["eng", "team"]).await;
    let own = json!({"permissions": READS});
    e.done("POST", NEW_OPS, own).await;
    let env = e.done("POST", KEYS, env_key()).await;
    let named = |binding: &str| binding.trim_start_matches("/v1/").to_owned();

    let of_ops = e.given_in("team", give_own("ops", "vera")).await;
    let got = e.by_key("DELETE", OPS, no_body()).await;
    refused(got, 400, &named(&of_ops));

    let condition = naming(&env, Some("prod"));
    let of_env = e.grant_in("team", "viewer", "tom", Some(condition)).await;
    let of_env = format!("{}/{}", on("team"), of_env.rsplit('/').next().unwrap());
    for tag in [PROD, ENV] {
        let got = e.by_key("DELETE", tag, no_body()).await;
        refused(got, 400, &named(&of_env));
    }

    let mut idp = provider(&org(), IDP);
    idp["spec"]["disabled"] = json!(true);
    e.put(IDP_KEY, idp).await;
    let got = e.by_key("DELETE", PROVIDER, no_body()).await;
    let why = got.1.to_string();
    assert!(why.contains(&named(&of_ops)) && why.contains(&named(&of_env)));
    refused(got, 400, "has users or groups with a role");

    for one in [of_ops, of_env] {
        e.done("DELETE", &one, no_body()).await;
    }
    for free in [OPS, PROD, ENV, PROVIDER] {
        e.done("DELETE", free, no_body()).await;
    }
    e.store.shutdown().await.unwrap();
}

/// The conditions of the folders are asked from the top, those of each in a request of their own: whoever
/// administers a lower folder neither takes the time or the answers of an upper one's, nor has another tag
/// meant by the names in them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lower_folder_s_conditions_do_not_hold_up_an_upper_one_s() {
    let mut e = Env::new().await;
    // Of a request with one that takes long there is no answer in time.
    let program = e.judged_by(|r| {
        let of = texts(r);
        let is_slow = of.contains(&"a slow one");
        let said = |t: &&str| json!({"value": **t != *"no"});
        (!is_slow).then(|| of.iter().map(said).collect())
    });
    let env = e.done("POST", KEYS, env_key()).await;
    e.tagged(&org(), &env, "prod", None).await;
    e.in_folders(&FOUR).await;
    let mut means = naming(&env, Some("prod"));
    means["formula"]["text"] = json!("of the upper one");
    // The same value by another name.
    let mut another = means.clone();
    another["formula"]["text"] = json!("another name");
    another["formula"]["tags"][0]["values"][0]["name"] = json!("dev");
    for (who, lower) in [("slow", cond("a slow one")), ("tag", another)] {
        // The lower one is stored first, and its name comes first too.
        e.grant_in(FOUR[2], "viewer", who, Some(lower)).await;
        e.grant_in(FOUR[1], "viewer", who, Some(means.clone()))
            .await;
        let (status, v) = e.says(e.user(who), ("GET", NETWORKS, no_body())).await;
        assert_eq!(status, 200, "{who}: {v}");
        // The lower one's is not needed then.
        assert_eq!(texts(program.asked().last().unwrap()), ["of the upper one"]);
    }
    // Those that leave it open are followed by the next.
    let before = program.asked().len();
    for (of, text) in FOUR.iter().zip(["no", "no", "yes", "no"]) {
        let text = cond(&format!("{text}{}", if text == "yes" { of } else { "" }));
        e.grant_in(of, "viewer", "deep", Some(text)).await;
    }
    assert_eq!(e.reads_networks("deep").await, 200);
    let asked = program.asked();
    let asked: Vec<_> = asked[before..].iter().map(texts).collect();
    assert_eq!(asked, [vec!["no"], vec![&format!("yes{}", FOUR[2])[..]]]);
    e.store.shutdown().await.unwrap();
}

/// The conditions of the folders above can take all the time of a decision. That of the project then has
/// no answer, and lets nobody in, though it is true.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conditions_above_that_take_all_the_time_let_nobody_in() {
    let mut e = Env::new().await;
    let program = e.judged_by(|r| {
        let of = texts(r);
        if of.iter().any(|t| t.starts_with("long")) {
            tokio::task::block_in_place(|| std::thread::sleep(Duration::from_millis(100)));
        }
        Some(of.iter().map(|t| json!({"value": *t == "yes"})).collect())
    });
    e.in_folders(&FOUR).await;
    for of in FOUR {
        // Each its own text, or it would be asked once.
        let text = cond(&format!("long {of}"));
        e.grant_in(of, "viewer", "eve", Some(text)).await;
    }
    e.grant_under(&web(), "viewer", "eve", cond("yes")).await;
    let reads = async |e: &Env| e.says(e.user("eve"), ("GET", NETWORKS, no_body())).await;
    let asked = || {
        let all = program.asked();
        all.iter().any(|r| texts(r).contains(&"yes"))
    };
    e.st.formulas = program.formulas_within(Duration::from_millis(250));
    let (status, v) = reads(&e).await;
    open(&(status.as_u16(), v));
    assert!(!asked());
    e.st.formulas = program.formulas();
    assert_eq!(reads(&e).await.0, 200);
    assert!(asked());
    e.store.shutdown().await.unwrap();
}

/// A condition on a tag that is asked for on a folder is kept with the uids of the tag, and moves the
/// organization's state key, by which alone the delete of a tag sees what came to name it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_on_a_tag_is_kept_on_a_folder() {
    let mut e = Env::new().await;
    let _program = e.judged_by(knows_tags);
    let env = e.done("POST", KEYS, env_key()).await;
    e.tagged(&org(), &env, "prod", None).await;
    e.in_folders(&["eng", "team"]).await;
    let of_org = state_key(&org()).unwrap();
    let state = async || e.raw(of_org.as_str()).await;
    let before = state().await;
    let mut body = give("viewer", "user", "vera");
    let formula = "resource.tags.env == 'prod'";
    body["spec"]["condition"] = json!({ "formula": formula });
    let one = e.given_in("team", body).await;
    let after = state().await;
    assert_eq!(before.value, after.value);
    assert!(after.revision > before.revision);

    let prod = json!({"name": "prod", "uid": env["values"][0]["uid"]});
    let tags = json!([{"key": "env", "key_uid": env["uid"], "values": [prod]}]);
    let shown = json!({"title": "", "formula": formula, "tags": tags});
    let read = e.done("GET", &one, no_body()).await;
    assert_eq!(read["spec"]["condition"], shown);
    assert_eq!(e.reads_networks("vera").await, 200);
    e.store.shutdown().await.unwrap();
}

/// A deny rule and a suspension hold who has their role on a folder as anybody else, for what is in the
/// folder and for the roles on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_and_a_suspension_hold_a_role_on_a_folder() {
    let e = Env::new().await;
    e.in_folders(&["eng", "team"]).await;
    let of_ada = e.given_in("eng", give("admin", "user", "ada")).await;
    let mut n = 0;
    // The status of a change in the project, and of one of the roles on the folder.
    let mut changes = async || {
        n += 1;
        let new = format!("{NETWORKS}?network_id=n{n}");
        let made = e.says(e.user("ada"), ("POST", &new, network())).await.0;
        let body = give("viewer", "user", &format!("u{n}"));
        let given = e.says(e.user("ada"), ("POST", &on("team"), body)).await.0;
        assert_eq!(e.reads_networks("ada").await, 200);
        (made.as_u16(), given.as_u16())
    };
    assert_eq!(changes().await, (200, 200));
    // Below the folder a rule or a suspension is on the project alone: the folder's roles go on.
    for (of, held) in [(org(), (403, 403)), (web(), (403, 200))] {
        e.rule(&of, "r").await;
        assert_eq!(changes().await, held, "a rule on {of:?}");
        e.no_rule("r").await;
        assert_eq!(changes().await, (200, 200));
        for level in LEVELS {
            let suspension = e.suspension_to(&of, level).await;
            assert_eq!(changes().await, held, "{level} on {of:?}");
            if of == org() {
                let took = e.status(e.user("ada"), "DELETE", &of_ada).await;
                assert_eq!(took, 403, "{level}");
            }
            e.resume(&suspension).await;
            assert_eq!(changes().await, (200, 200));
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A service account has a role on a folder as a person has: in what is below it, until it is taken
/// away, and for the account of that uid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_has_a_role_on_a_folder() {
    let e = Env::new().await;
    e.in_folders(&["eng", "team"]).await;
    e.new_folder("ops", None).await;
    let account = e.new_account("app").await;
    let uid: Uuid = account["metadata"]["uid"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let owner = AccountOwner::Organization { org: name("acme") };
    let reads = async |uid| {
        let who = AsAccount::of(owner.clone(), e.acme, uid);
        e.status(who, "GET", NETWORKS).await.as_u16()
    };
    e.given_in("ops", acme_s("viewer", "app")).await;
    assert_eq!(reads(uid).await, 403);
    let one = e.given_in("eng", acme_s("viewer", "app")).await;
    assert_eq!(reads(uid).await, 200);
    assert_eq!(reads(Uuid::now_v7()).await, 403);
    e.done("DELETE", &one, no_body()).await;
    assert_eq!(reads(uid).await, 403);
    e.store.shutdown().await.unwrap();
}

/// A role binding on a folder that cannot be read gives nothing and is in the list as such, with nothing of
/// what it holds. It keeps no provider from being deleted, and is taken away by its id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_role_binding_on_a_folder_gives_nothing_and_goes() {
    let e = Env::new().await;
    e.in_folders(&["eng", "team"]).await;
    let damaged = e.grant_in("eng", "admin", "mallory", None).await;
    assert_eq!(e.reads_networks("mallory").await, 200);
    let mut record = e.json_at(&damaged).await;
    record["v"] = json!(9);
    let again = e.state_again(folder("eng")).await;
    let record = put(&damaged, record.to_string().into_bytes());
    e.writes(vec![again, record]).await;
    assert_eq!(e.reads_networks("mallory").await, 403);

    let id = damaged.rsplit('/').next().unwrap();
    let unread = json!([{
        "metadata": {"uid": id, "node": folder("eng")},
        "status": {"applies": false, "reason": "unreadable"},
    }]);
    let all = on("eng");
    assert_eq!(e.done("GET", &all, no_body()).await["items"], unread);

    let mut idp = provider(&org(), IDP);
    idp["spec"]["disabled"] = json!(true);
    e.put(IDP_KEY, idp).await;
    e.done("DELETE", PROVIDER, no_body()).await;
    e.done("DELETE", &format!("{all}/{id}"), no_body()).await;
    assert_eq!(e.done("GET", &all, no_body()).await["items"], json!([]));
    e.store.shutdown().await.unwrap();
}
