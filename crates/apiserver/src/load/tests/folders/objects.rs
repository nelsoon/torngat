//! Who makes, reads, changes and deletes a folder (#559): decided on the folder, or on the one that the
//! query names as the parent. What is done then is in `tests/folders.rs`.

use super::*;

const FOLDERS: &str = "/v1/orgs/acme/folders";

/// The address that makes `folder` in `parent`.
fn new_in(folder: &str, parent: Option<&str>) -> String {
    let parent = parent.map_or_else(String::new, |p| format!("&parent={p}"));
    format!("{FOLDERS}?folder_id={folder}{parent}")
}

impl Env {
    /// The status of the answer to the user `id`, and what it says.
    async fn answers(&self, id: &str, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let (status, v) = self.says(self.user(id), (method, uri, body)).await;
        (status.as_u16(), v)
    }

    async fn uid_of_folder(&self, folder: &str) -> Uuid {
        let state = self.value(&state_at(folder)).await.unwrap();
        StateKey::decode(TenancyKind::Folder, &state).unwrap().uid
    }
}

/// A role on a folder holds for it and for the folders below it, and for no other: a create is decided
/// on the folder it is to be in, and a list on the one whose folders it shows. An editor changes a
/// folder and does not delete it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_on_a_folder_holds_for_the_folders_in_it() {
    let e = Env::new().await;
    for (folder, parent) in [
        ("eng", None),
        ("core", Some("eng")),
        ("team", Some("core")),
        ("ops", None),
    ] {
        let new = new_in(folder, parent);
        e.done("POST", &new, json!({"spec": {}})).await;
    }
    e.grant_in("eng", "admin", "ada", None).await;
    e.grant_in("core", "editor", "eddy", None).await;
    e.grant(&org(), "viewer", "vera").await;
    let (spec, none) = (json!({"spec": {}}), json!({}));
    let of_core = json!({"spec": {"display_name": "C", "parent": "eng"}});
    let one = |folder: &str| format!("{FOLDERS}/{folder}");
    let under = |folder: &str| format!("{FOLDERS}?parent={folder}");
    let all = FOLDERS.to_owned();
    for (who, method, uri, body, want) in [
        ("eddy", "POST", new_in("a", Some("core")), &spec, 200),
        ("eddy", "POST", new_in("b", Some("team")), &spec, 200),
        ("eddy", "POST", new_in("c", Some("eng")), &spec, 403),
        ("eddy", "POST", new_in("c", Some("ops")), &spec, 403),
        ("eddy", "POST", new_in("c", None), &spec, 403),
        ("eddy", "GET", under("core"), &none, 200),
        ("eddy", "GET", under("team"), &none, 200),
        ("eddy", "GET", under("eng"), &none, 403),
        ("eddy", "GET", all.clone(), &none, 403),
        ("eddy", "GET", one("team"), &none, 200),
        ("eddy", "GET", one("eng"), &none, 403),
        ("eddy", "PATCH", one("core"), &of_core, 200),
        ("eddy", "PATCH", one("ops"), &spec, 403),
        ("eddy", "DELETE", one("a"), &none, 403),
        ("vera", "GET", all, &none, 200),
        ("vera", "GET", under("team"), &none, 200),
        ("vera", "GET", one("ops"), &none, 200),
        ("vera", "POST", new_in("c", Some("ops")), &spec, 403),
        ("vera", "PATCH", one("core"), &of_core, 403),
        ("vera", "DELETE", one("a"), &none, 403),
        ("ada", "DELETE", one("ops"), &none, 403),
        // Allowed, and refused for what it says: it names no uid.
        ("ada", "DELETE", one("a"), &none, 400),
    ] {
        let (status, v) = e.answers(who, method, &uri, body.clone()).await;
        assert_eq!(status, want, "{who} {method} {uri}: {v}");
    }
    let uri = format!("{}?uid={}", one("a"), e.uid_of_folder("a").await);
    assert_eq!(e.answers("ada", "DELETE", &uri, none).await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// What `parent` names is refused before anything is decided about it when it is no name, or is there
/// twice: so also to who has no role at all, who is otherwise told only that. A folder that another
/// organization has is, in this one, a folder that is not there: nothing is given by a role on it, and
/// who has no role learns nothing of either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parent_that_is_no_name_or_there_twice_is_refused_before_a_decision() {
    let e = Env::new().await;
    testing::write_project(&e.store, "partner", "site").await;
    let body = json!({"spec": {}});
    e.done("POST", &new_in("eng", None), body.clone()).await;
    let theirs = "/v1/orgs/partner/folders?folder_id=theirs";
    e.done("POST", theirs, body.clone()).await;
    e.grant(&org(), "admin", "ada").await;
    let stored = async || {
        let all = Prefix::new("tenancy", [""; 0]).unwrap();
        let rows = e.store.list(&all, None, 1000).await.unwrap();
        rows.into_iter()
            .map(|(k, v)| (k, v.revision))
            .collect::<Vec<_>>()
    };
    let before = stored().await;
    for (parent, by_nobody, by_ada) in [
        ("parent=eng&parent=eng", 400, 400),
        ("parent=eng&parent=theirs", 400, 400),
        ("parent=theirs&parent=eng", 400, 400),
        ("parent=", 400, 400),
        ("parent=..", 400, 400),
        ("parent=Eng", 400, 400),
        ("parent=eng%2Fcore", 400, 400),
        ("parent=orgs%2Fpartner%2Ffolders%2Ftheirs", 400, 400),
        ("parent=theirs", 403, 404),
        ("parent=none", 403, 404),
    ] {
        for (method, uri) in [
            ("GET", format!("{FOLDERS}?{parent}")),
            ("POST", format!("{FOLDERS}?folder_id=x&{parent}")),
        ] {
            for (who, want) in [("nobody", by_nobody), ("ada", by_ada)] {
                let (status, v) = e.answers(who, method, &uri, body.clone()).await;
                assert_eq!(status, want, "{who} {method} {uri}: {v}");
            }
        }
    }
    // Who has no role is told the same of one that is there.
    let (status, there) = e
        .answers("nobody", "GET", &format!("{FOLDERS}?parent=eng"), json!({}))
        .await;
    let uri = format!("{FOLDERS}?parent=none");
    let (_, missing) = e.answers("nobody", "GET", &uri, json!({})).await;
    assert_eq!(status, 403);
    let reason = |v: &Value| v["error"]["details"][0]["reason"].clone();
    assert_eq!(reason(&there), reason(&missing));
    assert_eq!(stored().await, before);
    e.store.shutdown().await.unwrap();
}

/// A deny rule of the organization holds for its folders too: an `admin` reads them, and makes, changes
/// and deletes none while the rule is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_of_the_organization_holds_for_its_folders() {
    let e = Env::new().await;
    let spec = json!({"spec": {}});
    e.done("POST", &new_in("eng", None), spec.clone()).await;
    e.grant(&org(), "admin", "ada").await;
    let one = format!("{FOLDERS}/eng");
    let gone = format!("{one}?uid={}", e.uid_of_folder("eng").await);
    e.rule(&org(), "no-changes").await;
    for (method, uri) in [
        ("POST", new_in("x", None)),
        ("POST", new_in("x", Some("eng"))),
        ("PATCH", one.clone()),
        ("DELETE", gone.clone()),
    ] {
        let (status, v) = e.answers("ada", method, &uri, spec.clone()).await;
        assert_eq!(status, 403, "{method} {uri}: {v}");
        assert!(v.to_string().contains("denyRules/no-changes"), "{v}");
    }
    for uri in [FOLDERS, &one, &format!("{FOLDERS}?parent=eng")] {
        let (status, v) = e.answers("ada", "GET", uri, spec.clone()).await;
        assert_eq!(status, 200, "{uri}: {v}");
    }
    e.no_rule("no-changes").await;
    assert_eq!(e.answers("ada", "DELETE", &gone, json!({})).await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// A suspension of the organization refuses that a folder is made or changed, and lets it be read; it is
/// deleted only where the suspension lets things be deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspended_organization_s_folders_are_only_read() {
    let e = Env::new().await;
    let spec = json!({"spec": {}});
    e.done("POST", &new_in("eng", None), spec.clone()).await;
    e.grant(&org(), "admin", "ada").await;
    let suspensions = "/v1/platform/suspensions";
    let suspension = json!({"organization": "acme", "level": "changes", "reason": "unpaid"});
    let made = e.done("POST", suspensions, suspension).await;
    let one = &format!("{FOLDERS}/eng");
    let gone = &format!("{one}?uid={}", e.uid_of_folder("eng").await);
    for (method, uri, want) in [
        ("GET", FOLDERS, 200),
        ("GET", one, 200),
        ("GET", &format!("{FOLDERS}?parent=eng"), 200),
        ("POST", &new_in("x", None), 403),
        ("POST", &new_in("x", Some("eng")), 403),
        ("PATCH", one, 403),
        ("DELETE", gone, 403),
    ] {
        let (status, v) = e.answers("ada", method, uri, spec.clone()).await;
        assert_eq!(status, want, "{method} {uri}: {v}");
        assert!(status == 200 || v.to_string().contains("SUSPENDED"), "{v}");
    }
    let suspension = format!("{suspensions}/{}", made["uid"].as_str().unwrap());
    let to = json!({"deletes": "allowed", "reason": "cleaning up"});
    e.done("PATCH", &suspension, to).await;
    assert_eq!(e.answers("ada", "DELETE", gone, json!({})).await.0, 200);
    e.store.shutdown().await.unwrap();
}
