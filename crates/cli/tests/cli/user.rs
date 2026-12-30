//! `torngat user`, and what names a local user: the real binary against the real API.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use super::*;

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
        let line = format!("user create {name} --org acme");
        let (user, _) = self.coded(&line, name).await;
        user["metadata"]["uid"].as_str().unwrap().to_owned()
    }

    async fn state(&self, name: &str) -> Value {
        let user = self.ok(&format!("user get {name} --org acme")).await.json();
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
    let line = "user create marie --org acme --display-name Marie --ttl-seconds 3600";
    let (made, code) = u.coded(line, "code").await;
    let uid = made["metadata"]["uid"].as_str().unwrap();
    assert_eq!(made["spec"]["display_name"], "Marie");
    assert_eq!(made["status"]["state"], "invited");
    let list = u.ok("user list --org acme").await.stdout;
    let row: Vec<_> = list.lines().nth(1).unwrap().split_whitespace().collect();
    assert_eq!(row[..4], ["marie", uid, "invited", "-"], "{list}");
    assert_eq!(row[5], "Marie", "{list}");

    // A file that is there costs no code.
    let again = format!(
        "user create bob --org acme --out {}",
        u.file("code").display()
    );
    assert_eq!(u.run(&again).await.code, 1);
    assert_eq!(std::fs::read_to_string(u.file("code")).unwrap(), code);
    assert_eq!(u.run("user get bob --org acme").await.code, 1);

    let o = u.ok("user update marie --org acme --display-name M").await;
    assert_eq!(o.json()["spec"]["display_name"], "M");
    let o = u.ok("user rename marie marie-t --org acme").await;
    assert_eq!(o.json()["metadata"]["uid"], uid);
    u.ok("user revoke-sessions marie-t --org acme").await;
    let o = u.run("user remove-passkey marie-t phone --org acme").await;
    assert_eq!(o.code, 1, "she has none: {}", o.stdout);

    u.ok("user disable marie-t --org acme").await;
    assert_eq!(u.state("marie-t").await, "disabled");
    u.ok("user enable marie-t --org acme").await;
    assert_eq!(u.state("marie-t").await, "invited");

    let new = u.file("new");
    let reset = format!("user reset marie-t --org acme --out {}", new.display());
    let o = u.run(&reset).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("--confirm marie-t"), "{}", o.stderr);
    assert!(!new.exists(), "no code, no file");
    let (_, other) = u
        .coded("user reset marie-t --org acme --confirm marie-t", "new")
        .await;
    assert_ne!(other, code);

    let delete = "user delete marie-t --org acme --confirm marie-t";
    let o = u.run(delete).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("not disabled"), "{}", o.stderr);
    u.ok("user disable marie-t --org acme").await;
    let o = u.run("user delete marie-t --org acme").await;
    assert!(o.stderr.contains("--confirm marie-t"), "{}", o.stderr);
    assert_eq!(u.state("marie-t").await, "disabled");
    u.ok(delete).await;
    assert_eq!(u.run("user get marie-t --org acme").await.code, 1);
    u.end().await;
}

/// An answer that is lost: the user or the reset may be there, with a code that nobody has. After a refusal
/// nothing is said of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_that_may_be_lost_is_said() {
    let u = Users::new().await;
    let out = u.file("code");
    let create = format!("user create marie --org acme --out {}", out.display());
    let reset = format!(
        "user reset marie --org acme --confirm marie --out {}",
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
    let warns = "warning: marie has no passkey that signs in";

    let o = u
        .ok("access grant viewer user:local/marie --org acme")
        .await;
    assert_eq!(o.json()["spec"]["principal"]["id"], *marie);
    assert!(!o.stderr.contains("passkey that signs in"), "{}", o.stderr);
    let list = u.ok("access list --org acme").await.stdout;
    assert!(list.contains(&shown), "{list}");
    let why =
        "access troubleshoot --principal user:local/marie --permission iam.users.list --org acme";
    let told = u.ok(why).await.stdout;
    assert!(told.contains(&format!("for user:local/{marie}")), "{told}");
    let o = u
        .ok(&format!("access grant admin user:local/{marie} --org acme"))
        .await;
    assert!(o.stderr.contains(warns), "{}", o.stderr);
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
    assert!(!o.stderr.contains("passkey that signs in"), "{}", o.stderr);
    let spec = &o.json()["spec"];
    assert_eq!(
        (&spec["principal"]["id"], &spec["approvers"][0]["id"]),
        (&json!(marie), &json!(bob))
    );
    let o = u.ok(&format!("{add} admin")).await;
    assert!(o.stderr.contains(warns), "{}", o.stderr);
    assert!(
        o.stderr.contains("warning: bob has no passkey"),
        "{}",
        o.stderr
    );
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

/// A user whose name is the uid of another gets nothing that was meant for that one.
#[tokio::test(flavor = "multi_thread")]
async fn a_text_that_is_a_uid_is_looked_up_by_nobody_s_name() {
    let u = Users::new().await;
    // A uid can begin with a letter, and so be a name. The API makes them at random.
    let marie = loop {
        let uid = u.create("marie").await;
        if uid.starts_with(|c: char| c.is_ascii_alphabetic()) {
            break uid;
        }
        std::fs::remove_file(u.file("marie")).unwrap();
        u.ok("user disable marie --org acme").await;
        u.ok("user delete marie --org acme --confirm marie").await;
    };
    let other = u.create(&marie).await;
    assert_ne!(other, marie);
    let o = u
        .ok(&format!(
            "access grant viewer user:local/{marie} --org acme"
        ))
        .await;
    assert_eq!(o.json()["spec"]["principal"]["id"], *marie);
    assert_eq!(o.json()["status"]["user_name"], "marie");
    u.end().await;
}
