//! A guest, and a service of another organization, with a role on a folder that the project is in (#559):
//! those of whom the second read looks at the most again.

use torngat_api::tenancy::State as Life;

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
    /// Puts `web` of `partner` into a new folder, and every role binding of `web` on that folder: their
    /// keys there.
    async fn puts_in_a_folder(&self) -> Vec<Key> {
        let folder = json!({"kind": "folder", "org": "partner", "folder": "eng"});
        let of = Uuid::now_v7();
        let tree = format!(r#"{{"v":1,"folders":{{"eng":{{"parent":null,"uid":"{of}"}}}}}}"#);
        let mut project = self.e.json_at(WEB).await;
        project["spec"]["parent"] = json!("eng");
        let mut writes = vec![
            put("tenancy/orgs/partner/tree", tree.into_bytes()),
            put(FOLDER_STATE, state_of(of, Life::Active)),
            put(WEB, project.to_string().into_bytes()),
        ];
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
