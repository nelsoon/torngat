//! `torngat service-account`: the real binary against the real API, whose answers are lost on purpose.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::IntoResponse as _;

use super::*;

const ACCOUNT: &str = "/v1/orgs/acme/serviceAccounts/app";
const KEYS: &str = "/v1/orgs/acme/serviceAccounts/app/keys";

/// What becomes of a request in front of the API.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Fate {
    /// Served and answered: for one before another of the same path.
    Served,
    /// Served, and the answer lost.
    Lost,
    /// Not served, and no answer.
    Never,
}

/// By method and path.
type Fates = Arc<Mutex<Vec<(&'static str, String, Fate)>>>;

struct Accounts {
    e: Env,
    /// The API that treats the next requests of a method and path as told, once each.
    api: String,
    fates: Fates,
    /// The bodies it got.
    bodies: Arc<Mutex<Vec<String>>>,
}

/// See [`Accounts::meanwhile`].
struct Meanwhile {
    api: String,
    seen: Arc<AtomicUsize>,
}

impl Accounts {
    /// With the organization `acme` and its account `app`.
    async fn new() -> Self {
        let e = Env::new().await;
        e.ok(&["org", "create", "acme"]).await;
        e.ok(&["service-account", "create", "acme/app"]).await;
        let fates: Fates = Arc::default();
        let bodies: Arc<Mutex<Vec<String>>> = Arc::default();
        let (told, got) = (fates.clone(), bodies.clone());
        let layer = axum::middleware::from_fn(move |req: Request, next: Next| {
            let (told, got) = (told.clone(), got.clone());
            async move {
                let (head, body) = req.into_parts();
                let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
                got.lock()
                    .unwrap()
                    .push(String::from_utf8(body.to_vec()).unwrap());
                let fate = {
                    let mut told = told.lock().unwrap();
                    let at = told
                        .iter()
                        .position(|(m, p, _)| head.method == *m && head.uri.path() == p);
                    at.map(|at| told.remove(at).2)
                };
                let lost = StatusCode::SERVICE_UNAVAILABLE.into_response();
                if fate == Some(Fate::Never) {
                    return lost;
                }
                let answer = next.run(Request::from_parts(head, body.into())).await;
                if fate == Some(Fate::Lost) {
                    lost
                } else {
                    answer
                }
            }
        });
        let app = torngat_apiserver::router(testing::state(&e.store, e.dir.path())).layer(layer);
        let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
        let api = serve_app(app, Listener::Loopback, chain, key).await;
        Self {
            e,
            api,
            fates,
            bodies,
        }
    }

    /// An API that runs `commands` before it serves the first `DELETE`, and how many of those it got.
    async fn meanwhile(&self, commands: &'static [&'static [&'static str]]) -> Meanwhile {
        let seen = Arc::new(AtomicUsize::new(0));
        let (real, dir, again) = (
            self.e.api.clone(),
            self.e.dir.path().to_owned(),
            seen.clone(),
        );
        let layer = axum::middleware::from_fn(move |req: Request, next: Next| {
            let first = *req.method() == "DELETE" && again.fetch_add(1, Ordering::SeqCst) == 0;
            let (real, dir) = (real.clone(), dir.clone());
            async move {
                for args in commands.iter().filter(|_| first) {
                    let args = [&["service-account"], *args].concat();
                    let o = exec_in(&dir, &args, "key", [&real, &real], Some(&dir.join(CA))).await;
                    assert_eq!(o.code, 0, "{}", o.stderr);
                }
                next.run(req).await
            }
        });
        let state = testing::state(&self.e.store, self.e.dir.path());
        let app = torngat_apiserver::router(state).layer(layer);
        let (chain, key) = (self.e.api_tls.0.as_bytes(), self.e.api_tls.1.as_bytes());
        let api = serve_app(app, Listener::Loopback, chain, key).await;
        Meanwhile { api, seen }
    }

    fn next(&self, method: &'static str, path: &str, fate: Fate) {
        self.fates.lock().unwrap().push((method, path.into(), fate));
    }

    /// `torngat service-account <args>`, whose output never holds a private key.
    async fn run(&self, args: &[&str]) -> Out {
        let args = [&["service-account"], args].concat();
        let o = self.e.exec(&args, "key", &self.api).await;
        assert!(!o.stdout.contains("PRIVATE") && !o.stderr.contains("PRIVATE"));
        o
    }

    async fn ok(&self, args: &[&str]) -> Out {
        let o = self.run(args).await;
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
        o
    }

    /// The names and fingerprints of the account's keys.
    async fn keys(&self) -> Vec<(String, String)> {
        let account = self.ok(&["get", "acme/app"]).await.json();
        let keys = account["status"]["keys"].as_array().unwrap().iter();
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        keys.map(|k| (text(&k["name"]), text(&k["fingerprint"])))
            .collect()
    }

    fn file(&self, name: &str) -> PathBuf {
        self.e.dir.path().join(name)
    }

    /// The fingerprint of the key in the file `name`.
    async fn in_file(&self, name: &str) -> String {
        let args = ["admin-key", "fingerprint"];
        let o = self.e.exec(&args, name, &self.api).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        o.stdout.trim().to_owned()
    }
}

/// The arguments of the command that an error says finishes the work.
fn finishing(o: &Out) -> Vec<&str> {
    let (_, command) = o.stderr.split_once("torngat service-account ").unwrap();
    command.split_whitespace().collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_is_made_stopped_and_deleted() {
    let a = Accounts::new().await;
    let made = a.ok(&["create", "acme/idle", "--disabled"]).await.json();
    assert_eq!(made["spec"]["disabled"], true);
    let o = a.run(&["create", "acme/app"]).await;
    assert!(o.stderr.contains("ALREADY_EXISTS"), "{}", o.stderr);

    let disable = ["disable", "acme/app"];
    assert_eq!(a.ok(&disable).await.json()["spec"]["disabled"], true);
    // Disabling sends no etag, so that nothing is in its way; enabling needs the one read.
    let sent = a.bodies.lock().unwrap().last().unwrap().clone();
    assert_eq!(sent, r#"{"spec":{"disabled":true}}"#);
    let o = a.ok(&["enable", "acme/app"]).await;
    assert_eq!(o.json()["spec"]["disabled"], false);

    a.ok(&["key", "create", "acme/app", "ci", "--out", "ci.pem"])
        .await;
    let listed = a.ok(&["list", "--org", "acme"]).await.stdout;
    let rows: Vec<Vec<&str>> = listed
        .lines()
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(rows[0], ["NAME", "STATE", "KEYS"]);
    assert_eq!(rows[1][..4], ["app", "active", "ci", "(ends"], "{listed}");
    assert_eq!(rows[2], ["idle", "disabled", "-"], "{listed}");

    // Deleted only by its name typed again.
    let delete = ["delete", "acme/app"];
    let o = a.run(&delete).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("give --confirm app"), "{}", o.stderr);
    a.ok(&[&delete[..], &["--confirm", "app"]].concat()).await;
    let o = a.run(&["get", "acme/app"]).await;
    assert!(o.stderr.contains("NOT_FOUND"), "{}", o.stderr);
    for bad in ["acme", "acme/app/x", "Acme/app", "acme/"] {
        assert_eq!(a.run(&["get", bad]).await.code, 2, "{bad}");
    }
}

/// The ranges are set whole, with the etag as read, and `--anywhere` takes them away.
#[tokio::test(flavor = "multi_thread")]
async fn the_addresses_of_a_service_account_are_set_and_taken_away() {
    let a = Accounts::new().await;
    let (four, six) = ("203.0.113.0/24", "2001:db8:12::/48");
    let from = |v: &Value| v["spec"]["usable_from"]["addresses"].clone();
    let create = [
        "create",
        "acme/ci",
        "--usable-from",
        four,
        "--usable-from",
        six,
    ];
    assert_eq!(from(&a.ok(&create).await.json()), json!([four, six]));

    let o = a.ok(&["usable-from", "acme/app", six]).await;
    assert_eq!(from(&o.json()), json!([six]));
    assert!(o.stderr.contains("refused with 401"), "{}", o.stderr);
    let sent = a.bodies.lock().unwrap().last().unwrap().clone();
    assert!(serde_json::from_str::<Value>(&sent).unwrap()["etag"].is_string());

    let o = a.ok(&["usable-from", "acme/app", "--anywhere"]).await;
    assert_eq!(o.json()["spec"], json!({"disabled": false}));
    assert_eq!(o.stderr, IN_ACME);
    for bad in [
        &["0.0.0.0/0"][..],
        &["203.0.113.7/24"],
        &[],
        &[four, "--anywhere"],
    ] {
        let o = a.run(&[&["usable-from", "acme/app"], bad].concat()).await;
        assert_eq!(o.code, 2, "{bad:?}: {}", o.stderr);
    }
}

/// By the name that the list shows. One of another owner is refused with the reason, and gets nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_is_given_a_role_and_loses_it() {
    let a = Accounts::new().await;
    a.e.ok(&["project", "create", "acme/web"]).await;
    a.e.ok(&["org", "create", "other"]).await;
    a.ok(&["create", "other/app"]).await;
    let (app, web) = ("orgs/acme/serviceAccounts/app", "--project=acme/web");
    let grant = |who, on| ["access", "grant", "editor", who, on];
    let made = a.e.ok(&grant(app, web)).await.json();
    let principal = &made["spec"]["principal"];
    assert_eq!(principal["kind"], "service_account");
    let owner = json!({"kind": "organization", "org": "acme"});
    assert_eq!(
        (&principal["owner"], &principal["account"]),
        (&owner, &json!("app"))
    );

    let list = ["access", "list", web];
    let listed = a.e.ok(&list).await.stdout;
    let id = made["metadata"]["uid"].as_str().unwrap();
    let row = listed.lines().find(|l| l.starts_with(id)).unwrap();
    assert!(row.split_whitespace().any(|cell| cell == app), "{listed}");
    a.e.ok(&["access", "revoke", id, web]).await;

    let (other, of_web) = (
        "orgs/other/serviceAccounts/app",
        "orgs/acme/projects/web/serviceAccounts/app",
    );
    let (away, none) = (
        "only in its own organization",
        "there is no service account",
    );
    for (who, on, why) in [
        (other, web, away),
        (other, "--org=acme", away),
        ("platform/serviceAccounts/app", web, away),
        (of_web, "--org=acme", "only in its own project"),
        (of_web, web, none),
        ("orgs/acme/serviceAccounts/ghost", web, none),
    ] {
        let o = a.e.exec(&grant(who, on), "key", &a.api).await;
        assert_eq!(o.code, 1, "{who}: {}", o.stdout);
        assert!(o.stderr.contains(why), "{who} {on}: {}", o.stderr);
    }
    assert!(!a.e.ok(&list).await.stdout.contains("serviceAccounts"));
}

/// A deny rule is about one account, or lets one through, by the same name; one of another
/// organization is refused, and an account that a rule is about is not deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_deny_rule_names_a_service_account() {
    let a = Accounts::new().await;
    a.ok(&["create", "acme/backup"]).await;
    a.e.ok(&["org", "create", "other"]).await;
    a.ok(&["create", "other/app"]).await;
    let (app, backup) = (
        "orgs/acme/serviceAccounts/app",
        "orgs/acme/serviceAccounts/backup",
    );
    let create = |name, who| {
        let rule = ["deny-rule", "create", name, "--whole-org", "--changes"];
        [&rule[..], &["--for", who]].concat()
    };
    let one = create("acme/one", app);
    let made = a.e.ok(&one).await.json();
    let named = |v: &Value| {
        let v = &v[0];
        assert_eq!(v["kind"], "service_account");
        assert_eq!(v["owner"], json!({"kind": "organization", "org": "acme"}));
        v["account"].as_str().unwrap().to_owned()
    };
    assert_eq!(named(&made["spec"]["principals"]), "app");
    let others = [&create("acme/others", "all")[..], &["--except", backup]].concat();
    let made = a.e.ok(&others).await.json();
    assert_eq!(named(&made["spec"]["except"]), "backup");

    let listed = a.e.ok(&["deny-rule", "list", "--org", "acme"]).await.stdout;
    assert!(listed.contains(app) && listed.contains(backup), "{listed}");
    let o = a.run(&["delete", "acme/app", "--confirm", "app"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("deny rules name"), "{}", o.stderr);

    for (who, why) in [
        (
            "orgs/other/serviceAccounts/app",
            "its own organization only",
        ),
        (
            "orgs/acme/serviceAccounts/ghost",
            "there is no service account",
        ),
    ] {
        let o = a.e.exec(&create("acme/x", who), "key", &a.api).await;
        assert_eq!(o.code, 1, "{who}: {}", o.stdout);
        assert!(o.stderr.contains(why), "{who}: {}", o.stderr);
    }
}

/// Where an account may act outside is said, read and taken back; the reference is printed each time.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_is_allowed_outside_and_taken_back() {
    let a = Accounts::new().await;
    let made = a
        .ok(&["external-org", "allow", "acme/app", "partner"])
        .await;
    let made = made.json();
    let first = made["external_id"].as_str().unwrap().to_owned();
    assert_eq!(first.len(), 32, "{made}");
    let again = a
        .ok(&["external-org", "allow", "acme/app", "partner"])
        .await;
    assert_eq!(again.json(), made);
    let shown = a.ok(&["external-org", "show", "acme/app", "partner"]).await;
    assert_eq!(shown.json(), made);
    let table = a.ok(&["external-org", "list", "acme/app"]).await.stdout;
    let rows: Vec<Vec<_>> = table
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    let want = [
        vec!["ORGANIZATION", "EXTERNAL", "ID"],
        vec!["partner", &first],
    ];
    assert_eq!(rows, want);
    let new = ["external-org", "new-external-id", "acme/app", "partner"];
    let new = a.ok(&new).await.json();
    assert_ne!(new["external_id"], *first);
    a.ok(&["external-org", "delete", "acme/app", "partner"])
        .await;
    let gone = a.run(&["external-org", "get", "acme/app", "partner"]).await;
    assert_eq!(gone.code, 1);
    assert!(gone.stderr.contains("NOT_FOUND"), "{}", gone.stderr);

    // Refused here, before anything is sent.
    let sent = a.bodies.lock().unwrap().len();
    let own = a.run(&["external-org", "allow", "acme/app", "acme"]).await;
    assert_eq!(own.code, 1);
    assert_eq!(a.bodies.lock().unwrap().len(), sent, "{}", own.stderr);
}

/// Another organization's account is trusted with the reference it has for this one, shown with the
/// account, and trusted no longer.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_trusts_another_organization_s() {
    let a = Accounts::new().await;
    a.e.ok(&["org", "create", "partner"]).await;
    for half in [
        ["acme/partner", "--inbound"],
        ["partner/acme", "--outbound"],
    ] {
        a.e.ok(&[&["external-org", "set"], &half[..]].concat())
            .await;
    }
    a.ok(&["create", "partner/prog"]).await;
    let theirs = a
        .ok(&["external-org", "allow", "partner/prog", "acme"])
        .await;
    let theirs = theirs.json()["external_id"].clone();
    let add = |reference: &str| {
        let reference = format!("--external-id={reference}");
        ["trust", "add", "acme/app", "partner/prog", &reference].map(str::to_owned)
    };
    let given = add(theirs.as_str().unwrap());
    let given: Vec<_> = given.iter().map(String::as_str).collect();
    let before = a.ok(&["get", "acme/app"]).await.json();
    let made = a.ok(&given).await.json();
    assert_eq!(made["external_id"], theirs);
    // As it was read, so that one that arrives late brings back no trust that was ended.
    let sent = a.bodies.lock().unwrap().last().unwrap().clone();
    let sent: serde_json::Value = serde_json::from_str(&sent).unwrap();
    assert_eq!(sent["etag"], before["metadata"]["etag"]);
    assert!(sent["etag"].is_string());
    let shown = a.ok(&["get", "acme/app"]).await.json();
    assert_eq!(shown["status"]["trusts"], serde_json::json!([made]));
    let end = ["trust", "delete", "acme/app", "partner/prog"];
    a.ok(&end).await;
    let shown = a.ok(&["get", "acme/app"]).await.json();
    assert_eq!(shown["status"]["trusts"], serde_json::Value::Null);
    assert_eq!(a.run(&end).await.code, 1);

    let wrong = add(&"0".repeat(32));
    let wrong: Vec<_> = wrong.iter().map(String::as_str).collect();
    let refused = a.run(&wrong).await;
    assert_eq!(refused.code, 1);
    assert!(
        refused.stderr.contains("cannot be trusted"),
        "{}",
        refused.stderr
    );

    // Refused here, before anything is sent.
    let sent = a.bodies.lock().unwrap().len();
    for (to, reference, code) in [
        ("partner/prog", "--external-id=x", 2),
        ("acme/web", given[4], 1),
    ] {
        let args = ["trust", "add", "acme/app", to, reference];
        assert_eq!(a.run(&args).await.code, code);
    }
    assert_eq!(a.bodies.lock().unwrap().len(), sent);
}

/// One made again under the name meanwhile is another account: it stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_delete_removes_the_account_it_saw_and_no_other() {
    let a = Accounts::new().await;
    let m = a
        .meanwhile(&[
            &["delete", "acme/app", "--confirm", "app"],
            &["create", "acme/app"],
        ])
        .await;
    let delete = ["service-account", "delete", "acme/app", "--confirm", "app"];
    let o = a.e.exec(&delete, "key", &m.api).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("ABORTED"), "{}", o.stderr);
    a.ok(&["get", "acme/app"]).await;
}

/// The key stays in its file; the API gets the fingerprint.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_s_key_is_made_here_and_never_sent() {
    use std::os::unix::fs::PermissionsExt as _;
    let a = Accounts::new().await;
    let create = ["key", "create", "acme/app", "ci", "--out", "keys/ci.pem"];
    let o = a.ok(&[&create[..], &["--days", "10"]].concat()).await;
    let file = a.file("keys/ci.pem");
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&file), mode(&a.file("keys"))), (0o600, 0o700));
    let print = a.in_file("keys/ci.pem").await;
    assert_eq!(o.json()["fingerprint"], *print);
    assert_eq!(a.keys().await, [("ci".into(), print)]);
    let end = o.json()["expire_time"].as_str().unwrap().to_owned();
    assert!(o.stderr.contains(&format!("ends at {end}")), "{}", o.stderr);
    assert!(o.stderr.contains("the only copy"), "{}", o.stderr);
    let rfc3339 = &time::format_description::well_known::Rfc3339;
    let left =
        time::OffsetDateTime::parse(&end, rfc3339).unwrap() - time::OffsetDateTime::now_utc();
    assert_eq!(left.whole_days(), 9);
    let text = std::fs::read_to_string(&file).unwrap();
    for sent in a.bodies.lock().unwrap().iter() {
        assert!(!sent.contains("BEGIN"), "{sent}");
        assert!(text.lines().all(|line| !sent.contains(line)), "{sent}");
    }

    // Never over a file. The one there may be of a run that was cut: how to go on is said, and that it
    // may be a key that somebody else put there.
    let o = a.run(&create).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("may not be yours"), "{}", o.stderr);
    assert!(o.stderr.contains("Only if you made"), "{}", o.stderr);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    a.ok(&finishing(&o)).await;
    std::fs::write(a.file("notes"), "mine").unwrap();
    let o = a
        .run(&["key", "create", "acme/app", "b", "--out", "notes"])
        .await;
    assert_eq!(o.code, 1);
    assert!(!o.stderr.contains("--fingerprint"), "{}", o.stderr);
    assert_eq!(std::fs::read_to_string(a.file("notes")).unwrap(), "mine");
    // Nor is one that is no regular file read: this one would never end.
    let mut mkfifo = std::process::Command::new("mkfifo");
    let made = mkfifo.arg(a.file("pipe")).status().unwrap();
    assert!(made.success());
    let create = ["key", "create", "acme/app", "b", "--out", "pipe"];
    let o = tokio::time::timeout(std::time::Duration::from_secs(30), a.run(&create)).await;
    assert_eq!(o.expect("the command ends").code, 1);
    assert_eq!(a.keys().await.len(), 1);
}

/// The file of a key that the API surely did not take is of no use.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_is_refused_leaves_no_file() {
    let a = Accounts::new().await;
    let create = |account: &'static str, key: &'static str| {
        ["key", "create", account, key, "--out", "k.pem"]
    };
    a.ok(&create("acme/app", "ci")).await;
    std::fs::rename(a.file("k.pem"), a.file("ci.pem")).unwrap();
    for (account, why) in [("acme/app", "ALREADY_EXISTS"), ("acme/none", "NOT_FOUND")] {
        let o = a.run(&create(account, "ci")).await;
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains(why), "{}", o.stderr);
        assert!(o.stderr.contains("is removed"), "{}", o.stderr);
        assert!(!a.file("k.pem").exists());
    }
    assert_eq!(a.keys().await.len(), 1);

    // A `409` whose read is not answered does not say whose key has the name: the file stays.
    a.next("GET", ACCOUNT, Fate::Never);
    let o = a.run(&create("acme/app", "ci")).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("ALREADY_EXISTS"), "{}", o.stderr);
    assert!(o.stderr.contains("not known"), "{}", o.stderr);
    let print = a.in_file("k.pem").await;
    assert!(finishing(&o).contains(&print.as_str()), "{}", o.stderr);
    std::fs::remove_file(a.file("k.pem")).unwrap();

    // What the command line refuses is not sent, nor shown.
    let sent = a.bodies.lock().unwrap().len();
    let create = ["key", "create", "acme/app", "b"];
    let both = ["--out", "k.pem", "--fingerprint", "x"];
    let long = ["--out", "k.pem", "--days", "367"];
    let print = ["--fingerprint", "MIGHAgEAMBMGByqGSM49"];
    for (more, code) in [(&[][..], 2), (&both, 2), (&long, 2), (&print, 1)] {
        let o = a.run(&[&create[..], more].concat()).await;
        assert_eq!(o.code, code, "{more:?}: {}", o.stderr);
        assert!(!o.stderr.contains("MIGH"), "{}", o.stderr);
        assert!(!a.file("k.pem").exists());
    }
    assert_eq!(a.bodies.lock().unwrap().len(), sent);
}

/// Recorded or not, the key is in its file, and one more command always finishes.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_create_whose_answer_is_lost_can_be_finished() {
    let a = Accounts::new().await;
    // The account is read: the key is there.
    a.next("POST", KEYS, Fate::Lost);
    let o = a
        .ok(&["key", "create", "acme/app", "a", "--out", "a.pem"])
        .await;
    assert_eq!(o.json()["fingerprint"], *a.in_file("a.pem").await);

    // Not known to be there: it was not recorded, or that cannot be read either.
    for (key, fate, unread) in [("b", Fate::Never, false), ("c", Fate::Lost, true)] {
        let file = format!("{key}.pem");
        a.next("POST", KEYS, fate);
        if unread {
            a.next("GET", ACCOUNT, Fate::Never);
        }
        let create = [
            "key", "create", "acme/app", key, "--out", &file, "--days", "5",
        ];
        let first = a.run(&create).await;
        assert_eq!(first.code, 1);
        let print = a.in_file(&file).await;
        assert!(first.stderr.contains("not known"), "{}", first.stderr);
        // The same command again says the same.
        let again = a.run(&create).await;
        for o in [&first, &again] {
            let command = finishing(o);
            assert!(command.contains(&print.as_str()), "{command:?}");
            assert!(command.ends_with(&["--days", "5"]), "{command:?}");
            assert_eq!(a.ok(&command).await.json()["fingerprint"], *print);
        }
        assert!(a.keys().await.contains(&(key.into(), print)));
        a.ok(&["key", "delete", "acme/app", key]).await;
    }
}

/// A delete sent again finds another account than it was sent for, or no key: the account says
/// whether it was done. Another key that took the name meanwhile stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_delete_removes_the_key_it_saw_and_no_other() {
    let a = Accounts::new().await;
    let delete = ["key", "delete", "acme/app", "ci"];
    let path = format!("{KEYS}/ci");
    let create = |file| ["key", "create", "acme/app", "ci", "--out", file];
    for (file, fate) in [("1.pem", Fate::Lost), ("2.pem", Fate::Never)] {
        a.ok(&create(file)).await;
        a.next("DELETE", &path, fate);
        a.ok(&delete).await;
        assert_eq!(a.keys().await, []);
    }
    let o = a.run(&delete).await;
    assert!(o.stderr.contains("has no key ci"), "{}", o.stderr);

    // Neither the delete nor the read after it is answered.
    a.ok(&create("3.pem")).await;
    a.next("DELETE", &path, Fate::Never);
    a.next("GET", ACCOUNT, Fate::Served);
    a.next("GET", ACCOUNT, Fate::Never);
    let o = a.run(&delete).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("not known to be removed"), "{}", o.stderr);

    // Read each time, and no delete is answered: a lost one may have been served.
    for _ in 0..4 {
        a.next("DELETE", &path, Fate::Never);
    }
    let o = a.run(&delete).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("not known to be removed"), "{}", o.stderr);
    assert!(a.fates.lock().unwrap().is_empty());

    // The account changes between the read and the delete, once with another key under the name.
    for other in [false, true] {
        let at = a.keys().await;
        let changed: &[&[&str]] = if other {
            &[
                &["key", "delete", "acme/app", "ci"],
                &["key", "create", "acme/app", "ci", "--out", "4.pem"],
            ]
        } else {
            &[&["disable", "acme/app"]]
        };
        let m = a.meanwhile(changed).await;
        let args = [&["service-account"], &delete[..]].concat();
        let o = a.e.exec(&args, "key", &m.api).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(m.seen.load(Ordering::SeqCst), if other { 1 } else { 2 });
        let now = a.keys().await;
        assert_eq!(now.len(), usize::from(other));
        assert!(now.iter().all(|key| !at.contains(key)));
        if !other {
            a.ok(&create("5.pem")).await;
        }
    }
}

/// None of its keys works, and it can only be deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_account_that_cannot_be_read_is_shown_and_deleted() {
    let a = Accounts::new().await;
    let record = Key::new("iam", ["orgs", "acme", "serviceaccounts", "app"]).unwrap();
    let bytes = br#"{"v":9}"#.to_vec();
    let put = a.e.store.put(record, bytes, Precondition::None);
    put.await.unwrap();
    let listed = a.ok(&["list", "--org", "acme"]).await.stdout;
    assert!(listed.contains("app   unreadable"), "{listed}");
    let shown = a.ok(&["get", "acme/app"]).await.json();
    assert_eq!(shown["status"]["unreadable"], true);
    let o = a.run(&["key", "delete", "acme/app", "ci"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("cannot be read"), "{}", o.stderr);
    a.ok(&["delete", "acme/app", "--confirm", "app"]).await;
    a.ok(&["create", "acme/app"]).await;
}
