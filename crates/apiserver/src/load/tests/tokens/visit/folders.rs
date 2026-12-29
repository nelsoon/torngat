//! A guest, and a service of another organization, with a role on a folder that the project is in (#559):
//! those of whom the second read looks at the most again.

use torngat_api::identity::MAX_PROVIDERS_PER_ORGANIZATION;
use torngat_api::tenancy::State as Life;
use torngat_iam::FolderTree;

use super::super::super::folders::{Between, state_of};
use super::services::{ALLOWED, CI, beside};
use super::*;

const WEB: &str = "tenancy/orgs/partner/projects/web";
const FOLDER_STATE: &str = "tenancy/state/orgs/partner/folders/eng";

fn put(key: &str, value: Vec<u8>) -> Operation {
    let key = at(key);
    Operation::Put { key, value }
}

impl SignedIn {
    /// Puts `web` of `partner` into the new folder `eng`, and every role binding of `web` on that folder:
    /// their keys there.
    async fn puts_in_a_folder(&self) -> Vec<Key> {
        self.puts_below(&[]).await
    }

    /// The same with these new folders between them, each in the one before it.
    async fn puts_below(&self, others: &[&str]) -> Vec<Key> {
        let folder = json!({"kind": "folder", "org": "partner", "folder": "eng"});
        let of = Uuid::now_v7();
        let (mut tree, mut last) = (FolderTree::default(), Name::new("eng").unwrap());
        tree.add(last.clone(), of, None).unwrap();
        let mut writes = vec![put(FOLDER_STATE, state_of(of, Life::Active))];
        for other in others {
            let (uid, parent) = (Uuid::now_v7(), last);
            last = Name::new(*other).unwrap();
            tree.add(last.clone(), uid, Some(parent)).unwrap();
            let state = format!("tenancy/state/orgs/partner/folders/{other}");
            writes.push(put(&state, state_of(uid, Life::Active)));
        }
        let mut project = self.e.json_at(WEB).await;
        project["spec"]["parent"] = json!(last);
        let tree = tree.encode().unwrap().unwrap();
        writes.push(put("tenancy/orgs/partner/tree", tree));
        writes.push(put(WEB, project.to_string().into_bytes()));
        let on = given_on(node(&site()), "bindings").unwrap();
        let (rows, _) = self.e.store.read_prefixes(&[on]).await.unwrap();
        let mut keys = Vec::new();
        for (key, stored) in rows {
            let mut record: Value = serde_json::from_slice(&stored.value).unwrap();
            record["node"] = folder.clone();
            record["node_uid"] = json!(of);
            let id = key.as_str().rsplit('/').next().unwrap();
            let there = format!("iam/orgs/partner/folders/eng/bindings/{id}");
            writes.push(put(&there, record.to_string().into_bytes()));
            writes.push(Operation::Delete { key });
            keys.push(at(&there));
        }
        self.e.moves(&site(), writes).await;
        keys
    }

    /// Takes the role binding at `key` on the folder away.
    async fn takes_away(&self, key: &Key) {
        let state = put(FOLDER_STATE, self.e.raw(FOLDER_STATE).await.value);
        let gone = Operation::Delete { key: key.clone() };
        self.e.writes(vec![state, gone]).await;
    }
}

/// The largest write of a role binding is taken: a guest who has `admin` on the fourth folder down gives a
/// role that the organization made there, to somebody of their own organization. Above it they give none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_gives_a_role_on_the_lowest_folder() {
    let s = SignedIn::agreed().await;
    let mut above = String::new();
    for name in ["f1", "f2", "f3", "f4"] {
        let new = format!("/v1/orgs/partner/folders?folder_id={name}{above}");
        s.e.done("POST", &new, json!({"spec": {}})).await;
        above = format!("&parent={name}");
    }
    let reads = json!({"permissions": ["network.networks.list"]});
    let new = "/v1/orgs/partner/roles?role_id=ops";
    s.e.done("POST", new, reads).await;
    let of_acme =
        |id: &str| json!({"kind": "user", "organization": "acme", "provider": "idp", "id": id});
    let on = |folder: &str| format!("/v1/orgs/partner/folders/{folder}/roleBindings");
    let admin = json!({"spec": {"role": "admin", "principal": of_acme("ann")}});
    s.e.done("POST", &on("f4"), admin).await;
    let visit = s.visits(&s.signed("ann").await).await;
    let ops = json!({"role": "ops", "role_owner": "organization", "principal": of_acme("bob")});
    for (folder, want) in [("f4", 200), ("f3", 403)] {
        let ask = request("POST", &on(folder), &visit, json!({"spec": ops}));
        let (status, _, v) = s.send(ask).await;
        assert_eq!(status, want, "{folder}: {v}");
    }
    s.end().await;
}

/// A guest has the role that they were given on the folder, until it is taken away or their session at home
/// ends, also between the decision and the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_has_a_role_on_a_folder() {
    let s = SignedIn::agreed().await;
    s.grant_guest(&site(), "editor", "ann").await;
    let given = s.puts_in_a_folder().await;
    let ann = s.signed("ann").await;
    let visit = s.visits(&ann).await;
    let bob = s.visits(&s.signed("bob").await).await;
    assert_eq!(s.get(SITE, &visit).await.0, 200);
    assert_eq!(s.get(SITE, &bob).await.0, 403);
    let (status, v) = s.changes(&visit, async || ()).await;
    assert_eq!(status, 200, "{v}");

    let was = s.e.raw(SITE_KEY).await;
    let ended = async || s.ends(End::SignOut, &ann).await;
    let (status, v) = s.changes(&visit, ended).await;
    assert_eq!((status, reason(&v)), (401, &json!(SESSION_ENDED)), "{v}");
    let again = s.visits(&s.signed("ann").await).await;
    assert_eq!(s.get(SITE, &again).await.0, 200);
    let taken = async || s.takes_away(&given[0]).await;
    let (status, v) = s.changes(&again, taken).await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(s.e.raw(SITE_KEY).await, was);
    s.end().await;
}

/// The create of an eligibility with the most conditions is made: by a guest, on a project below four
/// folders, of a role of the organization's own, with people of as many providers as it can have. One
/// condition more is left in a transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_largest_create_of_an_eligibility_fits_a_transaction() {
    let s = SignedIn::agreed().await;
    let org = Name::new("partner").unwrap();
    let partner = Scope::Organization { org };
    let mut people = Vec::new();
    for n in 0..MAX_PROVIDERS_PER_ORGANIZATION {
        let (name, uid) = (format!("idp{n}"), Uuid::now_v7());
        let mut record = s.record(&partner, uid);
        record["metadata"]["name"] = json!(name);
        let key = format!("iam/orgs/partner/providers/{name}");
        s.e.put(&key, record).await;
        people.push(json!({"kind": "user", "provider": name, "id": format!("p{n}")}));
    }
    let own = json!({"permissions": ["network.networks.list"]});
    let roles = "/v1/orgs/partner/roles?role_id=ops";
    s.e.done("POST", roles, own).await;
    s.grant_guest(&partner, "admin", "ann").await;
    let others = ["core", "team", "apps"];
    s.puts_below(&others).await;
    let visit = s.visits(&s.signed("ann").await).await;

    let approvers = people.split_off(1);
    let spec = json!({"role": "ops", "role_owner": "organization", "max_seconds": 300,
        "principal": people[0], "approvers": approvers});
    let asked = json!({"node": node(&site()), "spec": spec});
    let made = request("POST", "/v1/orgs/partner/eligibilities", &visit, asked);
    let (status, _, v) = s.send(made).await;
    assert_eq!(status, 200, "{v}");

    // Its own key and the role; of the proof the state keys of the organization, the folders and the
    // project and the guest's session, and two of their own organization.
    let (own, of_home) = (2, 2);
    let proof = 1 + (1 + others.len()) + 1 + 1;
    let most = own + MAX_PROVIDERS_PER_ORGANIZATION + proof + of_home;
    assert_eq!(most + 1, torngat_store::MAX_CONDITIONS);
    s.end().await;
}

/// A guest whose session at home ends between the two reads of a decision is not let in by what the first
/// of them found.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_s_session_ends_between_the_two_reads() {
    let mut s = SignedIn::agreed().await;
    s.grant_guest(&site(), "editor", "ann").await;
    s.puts_in_a_folder().await;
    let ann = s.signed("ann").await;
    let visit = s.visits(&ann).await;
    let seam = s.e.st.seam.clone();
    let mut reads = 0;
    for ends in [false, true] {
        // The last two reads of a request are its decision's.
        let mut then = vec![Vec::new(); usize::saturating_sub(reads, 2)];
        if ends {
            let key = at(&key_of(&ann));
            then.push(vec![Operation::Delete { key }]);
        }
        let between = Between::new(&s.e.store, then);
        s.e.st.seam = seam.clone().with_read_index(between.clone());
        s.app = customers(&s.e.st, &s.keys);
        let (status, _, v) = s.get(SITE, &visit).await;
        match ends {
            false => assert_eq!(status, 200, "{v}"),
            true => {
                assert_eq!((status.as_u16(), reason(&v)), (401, &json!(SESSION_ENDED)));
                // Both were made again.
                assert!(between.reads() >= reads + 2, "{} {reads}", between.reads());
            }
        }
        reads = between.reads();
    }
    s.end().await;
}

/// A service has the role of the account that it acts as, given on the folder. Its decision reads as many
/// keys as one read has places for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_has_a_role_on_a_folder() {
    let (s, reference) = SignedIn::with_services().await;
    let given = s.puts_in_a_folder().await;
    let token = s.acts(&reference).await;
    let read = beside(CI, &token, "GET", SITE, json!(null));
    assert_eq!(s.send(read).await.0, 200);
    let change = |token: &str| {
        let body = json!({"labels": {"at": Uuid::now_v7()}});
        beside(CI, token, "PATCH", SITE, body)
    };
    let (status, _, v) = s.send(change(&token)).await;
    assert_eq!(status, 200, "{v}");

    let was = s.e.raw(SITE_KEY).await;
    let taken = async || s.takes_away(&given[0]).await;
    let (status, v) = s.write(change(&token), SITE_KEY, taken).await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(s.e.raw(SITE_KEY).await, was);
    s.e.done("DELETE", ALLOWED, json!({})).await;
    let read = beside(CI, &token, "GET", SITE, json!(null));
    assert_eq!(s.send(read).await.0, 401);
    s.end().await;
}
