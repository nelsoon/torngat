//! `torngat user`, and what names a local user: the real binary against the real API.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use time::format_description::well_known::Rfc3339;

use super::*;

/// What is said of a code that can still be used.
const STILL_USED: &str = "can still be used";

struct Users {
    e: Env,
    dir: tempfile::TempDir,
}

impl Users {
    /// With the organization `acme`.
    async fn new() -> Self {
        let e = Env::new().await;
        e.ok(&["org", "create", "acme"]).await;
        let dir = tempfile::TempDir::new().unwrap();
        Self { e, dir }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    async fn run(&self, line: &str) -> Out {
        self.e.run(&line.split(' ').collect::<Vec<_>>()).await
    }

    async fn ok(&self, line: &str) -> Out {
        let o = self.run(line).await;
        assert_eq!(o.code, 0, "{line}: {}", o.stderr);
        o
    }

    /// Runs `line`, which makes a code in the new file `name`: the user, and the code.
    async fn coded(&self, line: &str, name: &str) -> (Value, String) {
        let out = self.file(name);
        let o = self.ok(&format!("{line} --out {}", out.display())).await;
        let code = std::fs::read_to_string(&out).unwrap();
        assert!(code.starts_with("torngate1.") && code.ends_with('\n'));
        let mode = std::fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(!format!("{}{}", o.stdout, o.stderr).contains(code.trim()));
        assert!(o.stderr.contains("hand it over"), "{}", o.stderr);
        (o.json(), code)
    }

    async fn create(&self, name: &str) -> String {
        let line = format!("user create acme/{name} --display-name of-{name}");
        let (user, _) = self.coded(&line, name).await;
        user["metadata"]["uid"].as_str().unwrap().to_owned()
    }

    async fn state(&self, name: &str) -> Value {
        let user = self.ok(&format!("user get acme/{name}")).await.json();
        user["status"]["state"].clone()
    }

    async fn end(self) {
        self.e.store.shutdown().await.unwrap();
    }
}

/// A user from the first code to the delete, by each command.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_is_managed_by_the_commands() {
    let u = Users::new().await;
    // The API's own time for a code is a day.
    let within_the_hour = |user: &Value| {
        let until = user["status"]["code_expire_time"].as_str().unwrap();
        let until = time::OffsetDateTime::parse(until, &Rfc3339).unwrap();
        until <= time::OffsetDateTime::now_utc() + time::Duration::HOUR
    };
    let line = "user create acme/marie --display-name Marie --ttl-seconds 3600";
    let (made, code) = u.coded(line, "code").await;
    assert!(within_the_hour(&made), "{made}");
    let uid = made["metadata"]["uid"].as_str().unwrap();
    assert_eq!(made["spec"]["display_name"], "Marie");
    assert_eq!(made["status"]["state"], "invited");
    let list = u.ok("user list --org acme").await.stdout;
    let row: Vec<_> = list.lines().nth(1).unwrap().split_whitespace().collect();
    assert_eq!(row[..4], ["marie", uid, "invited", "-"], "{list}");
    assert_eq!(row[5], "Marie", "{list}");

    // A file that is there costs no code.
    let again = format!("user create acme/bob --out {}", u.file("code").display());
    assert_eq!(u.run(&again).await.code, 1);
    assert_eq!(std::fs::read_to_string(u.file("code")).unwrap(), code);
    assert_eq!(u.run("user get acme/bob").await.code, 1);

    let o = u.ok("user update acme/marie --display-name M").await;
    assert_eq!(o.json()["spec"]["display_name"], "M");
    let o = u.ok("user rename acme/marie marie-t").await;
    assert_eq!(o.json()["metadata"]["uid"], uid);
    u.ok("user revoke-sessions acme/marie-t").await;
    let o = u.run("user remove-passkey acme/marie-t phone").await;
    assert_eq!(o.code, 1, "she has none: {}", o.stdout);

    u.ok("user disable acme/marie-t").await;
    assert_eq!(u.state("marie-t").await, "disabled");
    u.ok("user enable acme/marie-t").await;
    assert_eq!(u.state("marie-t").await, "invited");

    let new = u.file("new");
    let reset = "user reset-passkeys acme/marie-t";
    let o = u.run(&format!("{reset} --out {}", new.display())).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("--confirm marie-t"), "{}", o.stderr);
    let who = format!("acme/marie-t, uid {uid} (M), stops");
    assert!(o.stderr.contains(&who), "{}", o.stderr);
    assert!(!new.exists(), "no code, no file");
    let reset = format!("{reset} --confirm marie-t --ttl-seconds 3600");
    let (made, other) = u.coded(&reset, "new").await;
    assert!(within_the_hour(&made), "{made}");
    assert_ne!(other, code);

    let delete = "user delete acme/marie-t --confirm marie-t";
    let o = u.run(delete).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("not disabled"), "{}", o.stderr);
    u.ok("user disable acme/marie-t").await;
    let o = u.run("user delete acme/marie-t").await;
    assert!(o.stderr.contains("--confirm marie-t"), "{}", o.stderr);
    assert_eq!(u.state("marie-t").await, "disabled");
    u.ok(delete).await;
    assert_eq!(u.run("user get acme/marie-t").await.code, 1);
    u.end().await;
}

/// The only one who has `admin` is kept out only by whoever says that they know it.
#[tokio::test(flavor = "multi_thread")]
async fn the_last_admin_is_disabled_only_when_that_is_acknowledged() {
    let u = Users::new().await;
    u.create("marie").await;
    u.ok("access grant admin user:local/marie --org acme").await;
    let o = u.run("user disable acme/marie").await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(
        o.stderr.contains("nobody else has the role"),
        "{}",
        o.stderr
    );
    assert_eq!(u.state("marie").await, "invited");
    u.ok("user disable acme/marie --acknowledge-lock-out").await;
    assert_eq!(u.state("marie").await, "disabled");
    u.end().await;
}

/// The name goes to another user between the question and the reset: it is said whose passkeys stopped, and
/// nobody gets the code.
#[tokio::test(flavor = "multi_thread")]
async fn a_reset_of_another_user_than_was_shown_is_an_error() {
    let u = Users::new().await;
    let (marie, bob) = (u.create("marie").await, u.create("bob").await);
    let (dir, api) = (u.e.dir.path().to_owned(), u.e.api.clone());
    let renamed = Arc::new(move |_: &str, path: &str, _| {
        if path.ends_with(":resetPasskeys") {
            for line in ["acme/marie marie-old", "acme/bob marie"] {
                let line: Vec<_> = "user rename".split(' ').chain(line.split(' ')).collect();
                let ca = dir.join(CA);
                let mut cmd = command(&dir, &line, "key", [&api, &api], Some(&ca));
                let o = tokio::task::block_in_place(|| cmd.output().unwrap());
                assert!(o.status.success(), "{o:?}");
            }
        }
        None
    });
    let api = u.e.api_failing(renamed).await;
    let out = u.file("code");
    let reset = format!(
        "user reset-passkeys acme/marie --confirm marie --out {}",
        out.display()
    );
    let line: Vec<_> = reset.split(' ').collect();
    let o = u.e.exec(&line, "key", &api).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert_eq!(o.stdout, "");
    let whose = format!(
        "the passkeys of uid {bob} (of-bob) were stopped, not those of uid {marie} (of-marie)"
    );
    assert!(o.stderr.contains(&whose), "{}", o.stderr);
    assert!(!o.stderr.contains("hand it over"), "{}", o.stderr);
    assert!(!o.stderr.contains("torngate1."), "{}", o.stderr);
    assert!(!out.exists());
    u.end().await;
}

/// An answer that is lost: the user or the reset may be there, with a code that nobody has. After a refusal
/// nothing is said of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_that_may_be_lost_is_said() {
    let u = Users::new().await;
    u.create("marie").await;
    let out = u.file("code");
    let create = format!("user create acme/bob --out {}", out.display());
    let reset = format!(
        "user reset-passkeys acme/marie --confirm marie --out {}",
        out.display()
    );
    for (line, says) in [
        (&create, "The user may be there already"),
        (&reset, "may be stopped already"),
    ] {
        let line: Vec<_> = line.split(' ').collect();
        for (status, may_be) in [(503, true), (403, false)] {
            let api = u.e.api_failing(Arc::new(move |method, _, _| {
                (method == "POST").then_some(status)
            }));
            let o = u.e.exec(&line, "key", &api.await).await;
            assert_eq!(o.code, 1);
            assert_eq!(o.stderr.contains(says), may_be, "{}", o.stderr);
            assert!(!out.exists(), "{status}");
        }
    }
    u.end().await;
}

/// What names a local user takes their name and sends the uid, and the lists show both. With `admin` it is said
/// whose code makes an administrator.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_user_is_named_by_their_name() {
    let u = Users::new().await;
    let (marie, bob) = (u.create("marie").await, u.create("bob").await);
    let shown = format!("user:local/{marie} (marie)");
    let warns = |name: &str, gets: &str| {
        format!(
            "warning: a code for a passkey of {name} can still be used: whoever has it {gets} of acme."
        )
    };

    let o = u
        .ok("access grant viewer user:local/marie --org acme")
        .await;
    assert_eq!(o.json()["spec"]["principal"]["id"], *marie);
    assert!(!o.stderr.contains(STILL_USED), "{}", o.stderr);
    let list = u.ok("access list --org acme").await.stdout;
    assert!(list.contains(&shown), "{list}");
    let why =
        "access troubleshoot --principal user:local/marie --permission iam.users.list --org acme";
    let told = u.ok(why).await.stdout;
    assert!(told.contains(&format!("for user:local/{marie}")), "{told}");
    let o = u
        .ok(&format!("access grant admin user:local/{marie} --org acme"))
        .await;
    let warning = warns("marie", "becomes administrator");
    assert!(o.stderr.contains(&warning), "{}", o.stderr);
    assert!(!o.stderr.contains("bob"), "{}", o.stderr);

    let none = u
        .run("access grant viewer user:local/nobody --org acme")
        .await;
    assert_eq!(none.code, 1);
    assert!(
        none.stderr.contains("looked for by their name"),
        "{}",
        none.stderr
    );

    let add = "access eligible add --org acme --user local/marie --approver user:local/bob --role";
    let o = u.ok(&format!("{add} viewer")).await;
    assert!(!o.stderr.contains(STILL_USED), "{}", o.stderr);
    let spec = &o.json()["spec"];
    assert_eq!(
        (&spec["principal"]["id"], &spec["approvers"][0]["id"]),
        (&json!(marie), &json!(bob))
    );
    let o = u.ok(&format!("{add} admin")).await;
    for warning in [
        warns("marie", "can become administrator"),
        warns("bob", "can make somebody administrator"),
    ] {
        assert!(o.stderr.contains(&warning), "{}", o.stderr);
    }
    let list = u.ok("access eligible list --org acme").await.stdout;
    assert!(list.contains(&shown), "{list}");
    assert!(list.contains(&format!("user:local/{bob} (bob)")), "{list}");

    let rule = "deny-rule create acme/stop --whole-org --for user:local/marie --except user:local/bob \
                --permission storage.volumes.delete";
    u.ok(rule).await;
    let list = u.ok("deny-rule list --org acme").await.stdout;
    for (uid, name) in [(&marie, "marie"), (&bob, "bob")] {
        assert!(
            list.contains(&format!("user:local/{uid} ({name})")),
            "{list}"
        );
    }
    u.end().await;
}

/// When a group is to get `admin` or a way to it, it is said of each member whose code can still be used.
#[tokio::test(flavor = "multi_thread")]
async fn who_is_in_a_group_that_gets_admin_is_warned_of() {
    let u = Users::new().await;
    let marie = u.create("marie").await;
    u.create("bob").await;
    let at = |kind: &str, uid: &str| Key::new("iam", ["orgs", "acme", "local", kind, uid]).unwrap();
    let ops = "0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11";
    // As the API stores them.
    let key = at("users", &marie);
    let stored = u.e.store.get(&key).await.unwrap().unwrap().value;
    let mut stored: Value = serde_json::from_slice(&stored).unwrap();
    stored["groups"] = json!([ops]);
    let group = json!({
        "version": stored["version"], "organization": stored["organization"], "uid": ops,
        "name": "ops", "display_name": "", "create_time": stored["create_time"], "created_by": "test",
    });
    for (key, record) in [(key, stored), (at("groups", ops), group)] {
        let value = serde_json::to_vec(&record).unwrap();
        let put = u.e.store.put(key, value, Precondition::None);
        put.await.unwrap();
    }

    let grant = format!("access grant admin group:local/{ops}");
    let add = "access eligible add --org acme --role admin";
    let other = "user:local/00000000-0000-0000-0000-000000000007";
    for (line, gets) in [
        (format!("{grant} --org acme"), "becomes administrator"),
        (
            format!("{add} --group local/{ops} --approver user:corp/ann"),
            "can become administrator",
        ),
        (
            format!("{add} --user corp/ann --approver group:local/{ops}"),
            "can make somebody administrator",
        ),
    ] {
        let o = u.run(&line).await;
        let warning = format!(
            "warning: a code for a passkey of marie can still be used: whoever has it {gets} of acme."
        );
        assert!(o.stderr.contains(&warning), "{line}: {}", o.stderr);
        assert!(!o.stderr.contains("bob"), "{line}: {}", o.stderr);
    }
    for line in [
        format!("access grant viewer group:local/{ops} --org acme"),
        format!("access grant admin {other} --org acme"),
    ] {
        let o = u.run(&line).await;
        assert!(!o.stderr.contains(STILL_USED), "{line}: {}", o.stderr);
    }
    let roles = u.ok("access list --org acme").await.stdout;
    assert!(roles.contains(&format!("group:local/{ops}")), "{roles}");
    u.end().await;
}

/// The warning of a code is there before the role or the eligibility is asked for, so also when the answer is
/// lost; and when nobody could look, that is said and the role is given.
#[tokio::test(flavor = "multi_thread")]
async fn the_warning_of_a_code_does_not_wait_for_the_answer() {
    let u = Users::new().await;
    let marie = u.create("marie").await;
    let bob = u.create("bob").await;
    let grant = format!("access grant admin user:local/{marie} --org acme");
    let add = format!(
        "access eligible add --org acme --role admin --user local/{marie} --approver user:local/{bob}"
    );
    let lost =
        u.e.api_failing(Arc::new(|method, _, _| (method == "POST").then_some(503)));
    let lost = lost.await;
    let unseen = u.e.api_failing(Arc::new(|_, path, _| {
        path.ends_with("/users").then_some(403)
    }));
    let unseen = unseen.await;
    for line in [&grant, &add] {
        let line: Vec<_> = line.split(' ').collect();
        let o = u.e.exec(&line, "key", &lost).await;
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains(STILL_USED), "{}", o.stderr);
        let o = u.e.exec(&line, "key", &unseen).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        let said = o.stderr.matches("it could not be checked").count();
        assert_eq!(said, 1, "{}", o.stderr);
    }
    u.end().await;
}

/// A user whose name has the form of a uid gets nothing that was meant for whoever has that uid.
#[tokio::test(flavor = "multi_thread")]
async fn a_text_that_is_a_uid_is_looked_up_by_nobody_s_name() {
    let u = Users::new().await;
    // One that the API makes begins with the time, so with a digit for ages, and a name with a letter.
    let uid = "abcdef01-2345-7000-8000-000000000001";
    assert_ne!(u.create(uid).await, uid);
    let o = u
        .run(&format!("access grant viewer user:local/{uid} --org acme"))
        .await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    let none = format!("there is no local user {uid}");
    assert!(o.stderr.contains(&none), "{}", o.stderr);
    assert!(!o.stderr.contains("by their name"), "{}", o.stderr);
    u.end().await;
}
