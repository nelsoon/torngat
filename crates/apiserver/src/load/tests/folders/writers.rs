//! Who writes what a decision about a user reads: the two reads of a chain are one view only as each of
//! these writes puts a state key again.

use torngat_seam::in_folder::InFolder;
use torngat_store::{Event, Watch};

use super::super::accounts::{is_disabled, key};
use super::super::grants::give;
use super::super::proof::labels;
use super::super::tags::env_key;
use super::super::tokens::{done_by, signed_in};
use super::*;

const ACME: &str = "/v1/orgs/acme";
const PARTNER: &str = "/v1/orgs/partner";
const PLATFORM: &str = "/v1/platform";

/// Of what is stored of an organization in `iam`, what is read again itself, as the caller's record, or
/// not read for a decision.
const NOT_BY_STATE: [&str; 3] = ["sessions", "sessioncount", "visits"];

/// The calls that write nothing which a decision on a project of theirs rests on: the resources in a
/// project, limits, sessions, the super admin, whose own record no role binding has, and the secret
/// of a provider's client, which has a key of its own. And the question why somebody has a permission, which
/// writes nothing at all.
const OF_NOTHING_READ: [&str; 13] = [
    "/instances",
    "/volumes",
    "/images",
    "/networks",
    "/constraints",
    "/quota",
    "/sessions",
    "/visits",
    "uperAdmin",
    "/passkeys:",
    ":newSetupCode",
    "WebClientSecret",
    "/policy:troubleshoot",
];

/// The state keys of which a write of `key` is to put one again, that of its own node first, if a decision
/// about a user can rest on what is there. A key that is not known here is taken for one of these. The
/// tree of an organization's folders is not asked for here ([`placed_anew`]).
fn moves_with(key: &str) -> Vec<Key> {
    let parts: Vec<_> = key.split('/').collect();
    let (org, own) = match parts[..] {
        ["iam", "orgs", _, family, ..] if NOT_BY_STATE.contains(&family) => return Vec::new(),
        // A folder's texts and its parent for people: a decision reads its state and the tree.
        ["tenancy", "orgs", _, "folders", _] => return Vec::new(),
        // Of a project that is in a folder: no decision reads it, and it goes with the project's own.
        ["tenancy", "orgs", org, "infolder", _, project] => {
            let (org, project) = (name(org), name(project));
            return vec![state_key(Node::Project { org, project }).unwrap()];
        }
        ["iam" | "holds" | "tenancy", "orgs", org, kind, of, ..] => {
            let (org, of) = (name(org), || name(of));
            let own = match kind {
                "projects" => Some(Node::Project {
                    org: org.clone(),
                    project: of(),
                }),
                "folders" => Some(Node::Folder {
                    org: org.clone(),
                    folder: of(),
                }),
                _ => None,
            };
            (org, own)
        }
        ["iam" | "holds" | "tenancy", "orgs", org, ..] => (name(org), None),
        _ => return Vec::new(),
    };
    let on = own.into_iter().chain([Node::Organization { org }]);
    on.map(|on| state_key(on).unwrap()).collect()
}

/// The folders of `acme` that are not in `new` where they are in `old`, or not there as the same one.
fn placed_anew(old: &FolderTree, new: &FolderTree) -> Vec<Name> {
    let place = |tree: &FolderTree, folder: &Name| {
        let chain = tree.down_to(folder)?;
        let parent = chain.iter().rev().nth(1).map(|(name, _)| (*name).clone());
        Some((chain.last()?.1, parent))
    };
    let mut anew = BTreeSet::new();
    for tree in [old, new] {
        let mut all: Vec<_> = tree.children(None).collect();
        while let Some(folder) = all.pop() {
            all.extend(tree.children(Some(folder)));
            if place(old, folder) != place(new, folder) {
                anew.insert(folder.clone());
            }
        }
    }
    anew.into_iter().collect()
}

struct Writers {
    e: Env,
    /// The customers' API, and the sessions of `ann` and `bob` there.
    app: axum::Router,
    ann: String,
    bob: String,
    changes: Watch,
    /// The state keys of the organizations and projects that are gone.
    gone: BTreeSet<Key>,
    /// Each method and path that was called.
    called: Vec<(String, String)>,
    /// Each key that a decision reads and one of the calls wrote.
    written: BTreeSet<String>,
    /// The folders of `acme`, as the last write left them.
    tree: FolderTree,
    /// The entry that each project of `acme` in a folder is to have, by the project's name, as its record
    /// says.
    to_have: BTreeMap<String, (String, Uuid)>,
    /// The entries that are there.
    entries: BTreeMap<String, Uuid>,
}

impl Writers {
    async fn new() -> Self {
        let (e, app, [ann, bob]) = signed_in(["ann", "bob"]).await;
        testing::write_project(&e.store, "partner", "site").await;
        // No identity provider is recorded before it opens.
        testing::open_super_admin(&e.store, "acme").await;
        let kept = ["iam", "tenancy", "holds"].map(|k| Prefix::new(k, [""; 0]).unwrap());
        Self {
            changes: e.store.watch_any(kept.to_vec()),
            gone: BTreeSet::new(),
            called: Vec::new(),
            written: BTreeSet::new(),
            app,
            ann,
            bob,
            tree: FolderTree::default(),
            to_have: BTreeMap::new(),
            entries: BTreeMap::new(),
            e,
        }
    }

    /// Takes over what the transaction `group` wrote of the projects of `acme` and of the entries of its
    /// folders' lists, which are to say the same after each one.
    fn agree_after(&mut self, group: &[Event], what: &str) {
        for of in group {
            let key = of.key.as_str();
            if let Some(project) = key.strip_prefix("tenancy/orgs/acme/projects/") {
                self.to_have.remove(project);
                let Some(v) = &of.value else { continue };
                let v: torngat_api::tenancy::Project = serde_json::from_slice(v).unwrap();
                if let Some(folder) = v.spec.parent {
                    let entry = format!("tenancy/orgs/acme/infolder/{folder}/{project}");
                    let entry = (entry, v.metadata.uid);
                    self.to_have.insert(project.to_owned(), entry);
                }
            } else if key.starts_with("tenancy/orgs/acme/infolder/") {
                match &of.value {
                    Some(v) => {
                        let entry = InFolder::decode(v).unwrap();
                        self.entries.insert(key.to_owned(), entry.uid)
                    }
                    None => self.entries.remove(key),
                };
            }
        }
        let to_have: BTreeMap<_, _> = self.to_have.values().cloned().collect();
        assert_eq!(self.entries, to_have, "{what}");
    }

    /// Sends it as the administrator, and looks at each transaction that it made.
    async fn done(&mut self, method: &str, uri: &str, body: Value) -> Value {
        let v = self.e.done(method, uri, body).await;
        self.look(method, uri);
        v
    }

    /// [`Writers::done`], sent by whom the session `who` is of.
    async fn by(&mut self, who: &str, method: &str, uri: &str, body: Value) -> Value {
        let v = done_by((&self.app, who), method, uri, body).await;
        self.look(method, uri);
        v
    }

    /// Looks at each transaction that the call made.
    fn look(&mut self, method: &str, uri: &str) {
        let path = uri.split('?').next().unwrap().to_owned();
        self.called.push((method.to_owned(), path));
        let mut groups = 0;
        while let Some(group) = self.changes.try_next_group() {
            groups += 1;
            let group = group.unwrap();
            self.agree_after(&group, &format!("{method} {uri}"));
            for of in &group {
                if of.key.as_str() == TREE {
                    // Every folder that has another place now, with its own state key.
                    let new = of.value.as_ref().map(|v| FolderTree::decode(v).unwrap());
                    let new = new.unwrap_or_default();
                    let anew = placed_anew(&self.tree, &new);
                    assert!(!anew.is_empty(), "{method} {uri}: the tree as it was");
                    for placed in anew {
                        let state = state_key(folder(placed.as_str())).unwrap();
                        let moves = group.iter().any(|with| with.key == state);
                        assert!(moves, "{method} {uri}: {placed} alone in the tree");
                    }
                    self.written.insert(TREE.to_owned());
                    self.tree = new;
                    continue;
                }
                let states = moves_with(of.key.as_str());
                let Some(own) = states.first() else {
                    continue;
                };
                self.written.insert(of.key.as_str().to_owned());
                // A suspension only refuses: whoever read one that is resumed now is refused by it.
                let is_resume = of.value.is_none() && of.key.as_str().starts_with("holds/");
                let moves = group.iter().any(|with| states.contains(&with.key));
                assert!(
                    moves || is_resume || self.gone.contains(own),
                    "{method} {uri}: {:?} alone",
                    of.key
                );
            }
            let states = group.iter();
            for state in states.filter(|e| e.key.as_str().starts_with("tenancy/state/")) {
                // An organization's stays, and says so.
                let is_there = state.value.as_ref().is_some_and(|v| {
                    let read = StateKey::decode(TenancyKind::Organization, v).unwrap();
                    !matches!(read.state, Life::Gone(_))
                });
                match is_there {
                    true => self.gone.remove(&state.key),
                    false => self.gone.insert(state.key.clone()),
                };
            }
        }
        assert!(groups > 0, "{method} {uri} wrote nothing");
    }

    async fn post(&mut self, uri: &str, body: Value) -> Value {
        self.done("POST", uri, body).await
    }

    async fn delete(&mut self, uri: &str) {
        self.done("DELETE", uri, json!({})).await;
    }

    /// The organization, a project, a provider, a role, a rule and tags.
    async fn of_an_organization(&mut self) {
        self.done("PATCH", ACME, labels()).await;
        let new = format!("{ACME}/projects?project_id=new");
        self.post(&new, json!({"spec": {}})).await;
        self.done("PATCH", &format!("{ACME}/projects/new"), labels())
            .await;

        let corp = &format!("{PROVIDERS}/corp");
        let spec = json!({"spec": {"issuer": "https://corp.example", "audiences": ["torngat"]}});
        let new = format!("{PROVIDERS}?identity_provider_id=corp");
        self.post(&new, spec).await;
        self.done("PATCH", corp, labels()).await;
        // One that was disabled long ago, in an organization that changed none this minute.
        let partner = Scope::Organization {
            org: name("partner"),
        };
        let mut off = provider(&partner, Uuid::from_u128(9));
        off["spec"]["disabled"] = json!(true);
        let off = put(
            "iam/orgs/partner/providers/idp",
            off.to_string().into_bytes(),
        );
        let written = vec![self.e.state_again(&partner).await, off];
        self.e.writes(written).await;
        let theirs = &format!("{PARTNER}/identityProviders/idp");
        let off = self.e.done("GET", theirs, json!({})).await;
        let read = json!({"etag": off["metadata"]["etag"]});
        self.post(&format!("{theirs}:enable"), read).await;
        self.post(&format!("{theirs}:disable"), json!({})).await;
        self.delete(theirs).await;

        let ops = &format!("{ACME}/roles/ops");
        let reads = json!({"permissions": ["network.networks.list"]});
        self.post(&format!("{ACME}/roles?role_id=ops"), reads).await;
        self.done("PATCH", ops, json!({"title": "x"})).await;
        self.delete(ops).await;
        let spec = json!({"principals": [{"kind": "all"}], "sets": ["changes"]});
        let rule = json!({"node": node(&web()), "spec": spec});
        let rules = format!("{ACME}/denyRules");
        self.post(&format!("{rules}?deny_rule_id=r"), rule).await;
        self.delete(&format!("{rules}/r")).await;
        for on in [org(), web()] {
            self.of_access_for_a_time(json!(node(&on))).await;
        }

        let keys = &format!("{ACME}/tagKeys");
        self.post(keys, env_key()).await;
        let values = &format!("{keys}/env/values");
        self.post(values, json!({"name": "test"})).await;
        for on in [ACME, &format!("{ACME}/projects/web")] {
            let tags = &format!("{on}/tagBindings");
            let tag = json!({"key": "env", "value": "prod"});
            self.post(tags, tag.clone()).await;
            self.delete(&format!("{tags}/env")).await;
            self.post(tags, tag).await;
            self.delete(&format!("{tags}?all=true")).await;
            let all = &format!("{on}/roleBindings");
            let given = self.post(all, give("viewer", "user", "vera")).await;
            let given = given["metadata"]["uid"].as_str().unwrap();
            self.delete(&format!("{all}/{given}")).await;
        }
        self.delete(&format!("{values}/test")).await;
        self.delete(&format!("{keys}/env")).await;
    }

    /// An eligibility on `on`, and what somebody asks for by it, with each answer.
    async fn of_access_for_a_time(&mut self, on: Value) {
        let eligible = format!("{ACME}/eligibilities");
        let person = |id: &str| json!({"kind": "user", "provider": "idp", "id": id});
        let spec = json!({"role": "viewer", "principal": person("ann"), "max_seconds": 300,
            "approvers": [person("bob")]});
        let asked = json!({"node": on, "spec": spec});
        let made = self.post(&eligible, asked).await;
        let made = made["metadata"]["uid"].as_str().unwrap();
        // Only a person whom it names asks for its role, and approves or denies it.
        let requests = &format!("{ACME}/accessRequests");
        let (ann, bob) = (self.ann.clone(), self.bob.clone());
        let wants = json!({"eligibility": made, "reason": "the disk is full"});
        for ends in [&["cancel"], &["deny"], &["approve", "revoke"][..]] {
            let asked = self.by(&ann, "POST", requests, wants.clone()).await;
            let one = format!("{requests}/{}", asked["uid"].as_str().unwrap());
            for how in ends {
                self.by(&bob, "POST", &format!("{one}:{how}"), json!({}))
                    .await;
            }
        }
        self.delete(&format!("{eligible}/{made}")).await;
    }

    /// A local user, and each act on them.
    async fn of_local_users(&mut self) {
        let users = format!("{ACME}/users");
        self.post(&format!("{users}?user_id=ann"), json!({})).await;
        let ann = &format!("{users}/ann");
        self.post(&format!("{ann}:revokeSessions"), json!({})).await;
        let off = self.post(&format!("{ann}:disable"), json!({})).await;
        let read = json!({"etag": off["metadata"]["etag"]});
        self.post(&format!("{ann}:enable"), read).await;
        let named = json!({"spec": {"display_name": "Ann"}});
        self.done("PATCH", ann, named).await;
        self.post(&format!("{ann}:rename"), json!({"name": "anna"}))
            .await;
        let anna = &format!("{users}/anna");
        let reset = self.post(&format!("{anna}:resetPasskeys"), json!({})).await;
        self.e.enrols(&reset, &["key", "phone"]).await;
        let one = json!({"name": "key"});
        self.post(&format!("{anna}:removePasskey"), one).await;
        self.of_groups(&json!({"user": "anna"})).await;
        self.post(&format!("{anna}:disable"), json!({})).await;
        self.delete(anna).await;
    }

    /// A group of local users, and each act on it, with `member` as its one member for a while.
    async fn of_groups(&mut self, member: &Value) {
        let groups = format!("{ACME}/groups");
        self.post(&format!("{groups}?group_id=dev"), json!({}))
            .await;
        let dev = &format!("{groups}/dev");
        let named = json!({"spec": {"display_name": "Developers"}});
        self.done("PATCH", dev, named).await;
        self.post(&format!("{dev}:rename"), json!({"name": "devs"}))
            .await;
        let devs = &format!("{groups}/devs");
        for how in ["addMember", "removeMember"] {
            self.post(&format!("{devs}:{how}"), member.clone()).await;
        }
        self.delete(devs).await;
    }

    /// Two folders, one in the other, and a role binding on that one for its delete to clear.
    async fn of_folders(&mut self) {
        let folders = &format!("{ACME}/folders");
        let new = format!("{folders}?folder_id=eng");
        self.post(&new, json!({"spec": {}})).await;
        let new = format!("{folders}?folder_id=team&parent=eng");
        self.post(&new, json!({"spec": {}})).await;
        let texts = json!({"spec": {"display_name": "Team", "parent": "eng"}});
        self.done("PATCH", &format!("{folders}/team"), texts).await;
        // A project in one, changed, refused where it is there already, and deleted. `api` is made again
        // under the organization.
        let api = &format!("{ACME}/projects/api");
        let new = |parent: &str| format!("{ACME}/projects?project_id=api{parent}");
        for parent in ["&parent=team", ""] {
            let made = self.post(&new(parent), json!({"spec": {}})).await;
            let parent = made["spec"]["parent"].clone();
            let texts = json!({"spec": {"display_name": "Api", "parent": parent}});
            self.done("PATCH", api, texts).await;
            let eng = &new("&parent=eng");
            let (status, _) = self.e.by_key("POST", eng, json!({"spec": {}})).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(self.entries.len(), usize::from(parent == "team"));
            // To another folder, out of all, and back.
            for to in [json!("eng"), json!(null), json!("team"), json!("eng")] {
                self.post(&format!("{api}:move"), json!({ "parent": to }))
                    .await;
                assert_eq!(self.entries.len(), usize::from(to != json!(null)));
            }
            let of = made["metadata"]["uid"].as_str().unwrap();
            self.delete(&format!("{api}?uid={of}")).await;
        }
        for to in [json!(null), json!("eng")] {
            let team = &format!("{folders}/team:move");
            self.post(team, json!({ "parent": to })).await;
        }
        let all = &format!("{folders}/team/roleBindings");
        let given = self.post(all, give("viewer", "user", "vic")).await;
        let given = given["metadata"]["uid"].as_str().unwrap();
        self.delete(&format!("{all}/{given}")).await;
        self.of_access_for_a_time(json!(folder("team"))).await;
        self.post(all, give("viewer", "user", "vera")).await;
        for folder in ["team", "eng"] {
            let state = self.e.value(&state_at(folder)).await.unwrap();
            let uid = StateKey::decode(TenancyKind::Folder, &state).unwrap().uid;
            self.delete(&format!("{folders}/{folder}?uid={uid}")).await;
        }
    }

    /// The service accounts, and what two organizations say of each other's.
    async fn of_service_accounts(&mut self) {
        let accounts = format!("{ACME}/serviceAccounts");
        let app = &format!("{accounts}/app");
        let new = format!("{accounts}?service_account_id=app");
        self.post(&new, json!({})).await;
        self.post(&format!("{app}/keys"), key("ci", 1)).await;
        self.delete(&format!("{app}/keys/ci")).await;

        let both = json!({"inbound_access": true, "outbound_access": true});
        let ours = &format!("{ACME}/externalOrganizations/partner");
        self.done("PUT", ours, both.clone()).await;
        let theirs = format!("{PARTNER}/externalOrganizations/acme");
        self.done("PUT", &theirs, both).await;
        let there = &format!("{app}/externalOrganizations/partner");
        self.done("PUT", there, json!({})).await;
        self.post(&format!("{there}:newExternalId"), json!({}))
            .await;
        self.delete(there).await;
        let new = format!("{PARTNER}/serviceAccounts?service_account_id=prog");
        self.post(&new, json!({})).await;
        let here = format!("{PARTNER}/serviceAccounts/prog/externalOrganizations/acme");
        let allowed = self.done("PUT", &here, json!({})).await;
        let trust = &format!("{app}/trusts/partner/prog");
        let with = json!({"external_id": allowed["external_id"]});
        self.done("PUT", trust, with).await;
        self.delete(trust).await;
        self.delete(ours).await;
        self.done("PATCH", app, is_disabled(true)).await;
        self.delete(app).await;
    }

    /// What the operator does to an organization, up to its end.
    async fn of_the_operator(&mut self) {
        let suspensions = &format!("{PLATFORM}/suspensions");
        let of_acme = json!({"organization": "acme", "level": "changes", "reason": "unpaid"});
        let mut of_web = of_acme.clone();
        of_web["project"] = json!("web");
        for suspension in [of_acme, of_web] {
            let made = self.post(suspensions, suspension).await;
            let one = &format!("{suspensions}/{}", made["uid"].as_str().unwrap());
            let to = json!({"deletes": "allowed", "reason": "cleaning up"});
            self.done("PATCH", one, to).await;
            let paid = json!({"reason": "paid"});
            self.post(&format!("{one}:resume"), paid).await;
        }
        // One that cannot be read is resumed by its names.
        let damaged = put("holds/orgs/acme", br#"{"v":2}"#.to_vec());
        let written = vec![self.e.state_again(&org()).await, damaged];
        self.e.writes(written).await;
        let of = json!({"organization": "acme", "reason": "damaged"});
        self.post(&format!("{suspensions}:resume"), of).await;

        let all = &format!("{PLATFORM}/organizations");
        let new = format!("{all}?organization_id=fresh");
        self.post(&new, json!({"spec": {}})).await;

        // What the platform's support asks for, and the answers of an administrator of the organization.
        let support = &format!("{all}/acme/accessRequests");
        let admin = give("admin", "user", "bob");
        self.post(&format!("{ACME}/roleBindings"), admin).await;
        let bob = self.bob.clone();
        for on in [org(), web()] {
            let wants = json!({"node": node(&on), "reason": "ticket 1"});
            for (answer, ends) in [("", "cancel"), ("approve", "revoke"), ("deny", "")] {
                let asked = self.post(support, wants.clone()).await;
                let id = asked["uid"].as_str().unwrap();
                if !answer.is_empty() {
                    let uri = format!("{ACME}/accessRequests/{id}:{answer}");
                    self.by(&bob, "POST", &uri, json!({})).await;
                }
                if !ends.is_empty() {
                    self.post(&format!("{support}/{id}:{ends}"), json!({}))
                        .await;
                }
            }
        }

        // With something in each for its delete to clear.
        let vera = give("viewer", "user", "vera");
        for on in [ACME, &format!("{ACME}/projects/web")] {
            self.post(&format!("{on}/roleBindings"), vera.clone()).await;
        }
        for project in ["web", "new"] {
            let of = Scope::Project {
                org: name("acme"),
                project: name(project),
            };
            let uid = uid(&self.e.store, &of).await;
            self.delete(&format!("{ACME}/projects/{project}?uid={uid}"))
                .await;
        }
        self.delete(&format!("{all}/acme")).await;
    }

    /// Whether the call of `method` at `path`, as the table writes it, was made.
    fn has_called(&self, method: &str, path: &str) -> bool {
        let is_of = |(got, want): (&str, &str)| match want.split_once('}') {
            // What comes after the name is a custom method.
            Some((_, method)) => {
                got.split_once(':').map_or("", |(_, m)| m) == method.trim_start_matches(':')
            }
            None => got == want,
        };
        self.called.iter().any(|(m, uri)| {
            let (uri, path) = (uri.split('/'), path.split('/'));
            m.eq_ignore_ascii_case(method)
                && uri.clone().count() == path.clone().count()
                && uri.zip(path).all(is_of)
        })
    }
}

/// Whatever a decision about a user rests on, below the organization or on it, is written together with the
/// state key of its node or organization, by every route: each is called here, or named as one that writes
/// nothing of the kind. A suspension that is resumed needs none, as it only refuses. On an organization or a
/// project that is gone nothing gives anything any more, and what is left is cleared without one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_writer_of_what_a_decision_reads_moves_a_state_key() {
    let mut w = Writers::new().await;
    w.of_an_organization().await;
    w.of_local_users().await;
    w.of_folders().await;
    w.of_service_accounts().await;
    w.of_the_operator().await;
    assert_eq!(w.entries, BTreeMap::new());

    // So that this does not pass for want of a name.
    for family in [
        "iam/orgs/acme/bindings/",
        "iam/orgs/acme/projects/web/bindings/",
        "iam/orgs/acme/projects/web/tags",
        "iam/orgs/acme/providers/",
        "iam/orgs/acme/roles/",
        "iam/orgs/acme/denyrules/",
        "iam/orgs/acme/eligible/",
        "iam/orgs/acme/requests/",
        "iam/orgs/acme/supportrequests/",
        "iam/orgs/acme/tags",
        "iam/orgs/acme/tag-keys/",
        "iam/orgs/acme/serviceaccounts/",
        "iam/orgs/acme/local/users/",
        "iam/orgs/acme/local/groups/",
        "iam/orgs/acme/local/groupnames/",
        "iam/orgs/acme/outside/",
        "iam/orgs/partner/outsideaccounts/",
        "holds/orgs/acme",
        "holds/orgs/acme/projects/web",
        "tenancy/orgs/acme/projects/web",
        "tenancy/orgs/acme/infolder/team/api",
        TREE,
        "iam/orgs/acme/folders/team/bindings/",
    ] {
        let found = w.written.iter().any(|key| key.starts_with(family));
        assert!(found, "{family}: {:?}", w.written);
    }
    let (_, table) = routes::all(None);
    let of_one = [
        "/v1/orgs/",
        "/v1/platform/suspensions",
        "/v1/platform/organizations",
    ];
    let calls = table.calls().iter().filter(|c| c.verb != Verb::Get);
    let calls = calls.map(|c| (format!("{:?}", c.verb), format!("{}{}", c.path, c.suffix)));
    let missing: Vec<_> = calls
        .filter(|(_, path)| of_one.iter().any(|of| path.starts_with(of)))
        .filter(|(_, path)| !OF_NOTHING_READ.iter().any(|of| path.contains(of)))
        .filter(|(method, path)| !w.has_called(method, path))
        .collect();
    assert_eq!(missing, [], "each is to be called here too");
    w.e.store.shutdown().await.unwrap();
}
