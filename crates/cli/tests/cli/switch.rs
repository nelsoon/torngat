//! `torngat org switch`: which session the later commands act with, and in which organization.

use super::*;

const SWITCH_THERE: [&str; 3] = ["org", "switch", "partner"];
const HERE: [&str; 3] = ["api", "GET", PROJECTS];
const NODES: [&str; 3] = ["api", "GET", "/v1/platform/nodes"];

impl Signed {
    fn pointer(&self) -> PathBuf {
        self.path("../current")
    }

    /// Which session is current; `None`: none is.
    pub(super) fn current(&self) -> Option<Value> {
        let bytes = std::fs::read(self.pointer()).ok()?;
        let mode = std::fs::metadata(self.pointer())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let whole: Value = serde_json::from_slice(&bytes).unwrap();
        let cluster = whole["cluster"].as_str().unwrap();
        assert!(cluster.starts_with("sha256:"), "{cluster}");
        let named = json!({"version": 1, "session": whole["session"],
            "organization": whole["organization"], "cluster": cluster, "user": whole["user"]});
        assert_eq!(whole, named);
        // A uid or a hash: not whom the provider names.
        let user = whole["user"].as_str().unwrap();
        let is_it = |kind| user.strip_prefix(kind).is_some_and(|it| !it.is_empty());
        assert!(is_it("uid:") || is_it("sha256:"), "{user}");
        Some(json!([whole["session"], whole["organization"]]))
    }

    /// Runs `args`, which must work.
    async fn does(&self, args: &[&str]) -> Out {
        let o = self.run(args).await;
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
        o
    }

    /// Runs `args`, which must send nothing and say each of `says`.
    async fn sends_nothing(&self, args: &[&str], says: &[&str]) -> Out {
        self.sent();
        let o = self.run(args).await;
        assert_ne!(o.code, 0, "{args:?}: {}", o.stdout);
        for says in says {
            assert!(o.stderr.contains(says), "{args:?}, {says}: {}", o.stderr);
        }
        assert_eq!(self.sent(), [], "{args:?}");
        o
    }

    /// What was sent, with which token.
    fn asked(&self) -> Vec<(String, String)> {
        let sent = self.sent().into_iter();
        sent.map(|(asked, token, _)| (asked, token)).collect()
    }

    /// An administrator's key at its default place.
    fn has_an_administrator_s_key(&self) -> PathBuf {
        let sessions = self.path("");
        let key = sessions.parent().unwrap().join("admin.pem");
        write_private(&key, testing::admin_key().0.as_bytes());
        key
    }

    /// Keeps the session `acme` under `name` too, with what `change` makes of it.
    fn also(&self, name: &str, change: impl FnOnce(&mut Value)) {
        let mut session = self.kept();
        change(&mut session);
        let file = self.path(&format!("{name}.json"));
        write_private(&file, session.to_string().as_bytes());
    }

    /// Runs `args` with the variable `name`.
    async fn run_with(&self, (name, value): (&str, &str), args: &[&str]) -> Out {
        let mut cmd = self.command(&self.api, args);
        cmd.env(name, value);
        checked_output(output(cmd).await)
    }
}

fn provider(issuer: &str, subject: &str) -> Value {
    json!({"kind": "provider", "issuer": issuer, "client_id": "torngat-cli", "subject": subject})
}

/// It names the session, and not the person: who that is comes from the provider.
fn of_another_person(session: &str, org: &str) -> String {
    format!(
        "error: the session {session} at {org} is of another person than the current one: to switch to it, \
         `torngat --session {session} org switch {org}`; to have one of your own made there, \
         `torngat org switch {org} --as NAME`. Nothing was changed\n"
    )
}

/// With a current session that is gone, or whose sign-in is, `org switch` takes a session that is there of the
/// same person at the same cluster, and no other. A new one is made only of a session that is named.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_from_a_session_that_is_gone_takes_no_other_person_s() {
    let s = Signed::new(3600).await;
    s.does(&SWITCH_THERE).await;
    let partner = s.current();
    let own = s.kept();
    s.also("work", |_| {});
    std::fs::remove_file(s.path("acme.json")).unwrap();
    let third = ["org", "switch", "third"];
    let here = ["org", "switch", "acme"];
    let from = "`torngat --session NAME org switch third`";
    let put = |change: &dyn Fn(&mut Value)| {
        let mut session = own.clone();
        change(&mut session);
        write_private(&s.path("work.json"), session.to_string().as_bytes());
    };
    let ca = kept_ca(&torngat_pki::Ca::generate().unwrap());
    for current_is_there in [true, false] {
        if !current_is_there {
            std::fs::remove_file(s.path("partner.json")).unwrap();
        }
        put(&|_| {});
        s.sends_nothing(&third, &[from]).await;
        put(&|s| s["whose"] = provider("https://idp.test", "bob"));
        let o = s.sends_nothing(&here, &[]).await;
        assert_eq!(o.stderr, of_another_person("work", "acme"));
        put(&|s| {
            s["ca"] = json!(ca);
            s["apis"] = json!(["https://192.0.2.7:6443"]);
        });
        let says = ["work at acme is of another cluster (https://192.0.2.7:6443)"];
        s.sends_nothing(&here, &says).await;
        assert_eq!(s.current(), partner);
    }
    put(&|_| {});
    let o = s.does(&here).await;
    assert!(o.stdout.contains("as ada (session work)"), "{}", o.stdout);
    assert_eq!(s.sent(), []);
    std::fs::rename(s.path("work.json"), s.path("mine.json")).unwrap();
    s.sends_nothing(&third, &[from]).await;
    s.does(&[&["--session", "mine"], &third[..]].concat()).await;
    assert_eq!(s.asked(), [step(SWITCH, session_token(0))]);
    assert_eq!(s.current(), Some(json!(["third", "third"])));
}

/// A session of one's own at the other organization is gone to with no request, and one of another person is
/// to be named. A new one takes the name of none that is another, or that cannot be read.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_finds_the_person_s_own_session_and_writes_over_no_other() {
    let s = Signed::new(3600).await;
    s.does(&["org", "switch", "acme"]).await;
    let acme = s.current();
    s.also("theirs", |s| {
        s["organization"] = json!("partner");
        s["whose"] = provider("https://idp.test", "bob");
    });
    let named = [&["--session", "theirs"], &SWITCH_THERE[..]].concat();
    let o = s.sends_nothing(&SWITCH_THERE, &[]).await;
    assert_eq!(o.stderr, of_another_person("theirs", "partner"));
    assert_eq!(s.current(), acme);
    s.also("mine", |s| s["organization"] = json!("partner"));
    let o = s.does(&SWITCH_THERE).await;
    assert!(
        o.stdout.contains("in partner as ada (session mine)"),
        "{}",
        o.stdout
    );
    assert_eq!(s.current(), Some(json!(["mine", "partner"])));
    let o = s.does(&named).await;
    assert!(
        o.stdout.contains("in partner as bob (session theirs)"),
        "{}",
        o.stdout
    );
    assert_eq!(s.current(), Some(json!(["theirs", "partner"])));
    assert_eq!(s.sent(), []);

    s.does(&["--session", "acme", "org", "switch", "acme"])
        .await;
    let theirs = s.kept_as("theirs");
    for (name, says) in [
        ("theirs", "that is not one of these"),
        ("acme", "that you go from"),
    ] {
        let anew = [&SWITCH_THERE[..], &["--as", name]].concat();
        s.sends_nothing(&anew, &[says, "another name with --as"])
            .await;
    }
    assert_eq!(s.kept_as("theirs"), theirs);
    s.also("theirs", |s| {
        s["ca"] = json!(kept_ca(&torngat_pki::Ca::generate().unwrap()));
    });
    let anew = [&SWITCH_THERE[..], &["--as", "theirs"]].concat();
    s.sends_nothing(&anew, &["theirs of another cluster (https://"])
        .await;
    for name in ["theirs", "mine"] {
        std::fs::remove_file(s.path(&format!("{name}.json"))).unwrap();
    }

    // Of a later torngat, perhaps.
    let later = br#"{"version": 9}"#;
    write_private(&s.path("partner.json"), later);
    let there = ["project", "list", "--org", "partner"];
    for args in [
        &SWITCH_THERE[..],
        &[&SWITCH_THERE[..], &["--as", "partner"]].concat(),
        &[&["--session", "acme"], &SWITCH_THERE[..]].concat(),
        &there,
    ] {
        s.sends_nothing(args, &["partner.json", "has format 9"])
            .await;
        assert_eq!(std::fs::read(s.path("partner.json")).unwrap(), later);
    }
    assert_eq!(s.current(), acme);
    // Under another name it is in nobody's way, and that one is made again there.
    let anew = [&SWITCH_THERE[..], &["--as", "work"]].concat();
    for _ in 0..2 {
        s.does(&["--session", "acme", "org", "switch", "acme"])
            .await;
        s.does(&anew).await;
        assert_eq!(s.asked()[0], step(SWITCH, session_token(0)));
        assert_eq!(s.current(), Some(json!(["work", "partner"])));
    }
}

fn step(what: &str, token: String) -> (String, String) {
    (what.to_owned(), token)
}

fn get(path: &str) -> String {
    format!("GET {path}")
}

/// After it, commands act there, also beside an administrator's key and other sessions; back at the person's
/// own nothing is asked of the API; from there to a third the session is made of the one at their own; and
/// `--none` leaves it all as before the first.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_is_where_the_next_commands_act() {
    let s = Signed::new(3600).await;
    let key = s.has_an_administrator_s_key();
    let o = s.does(&SWITCH_THERE).await;
    let says = [
        "now in partner as ada",
        "(session partner)",
        "TORNGAT_SESSION=",
    ];
    let says = says
        .into_iter()
        .chain([key.to_str().unwrap(), "--key-file"]);
    for says in says {
        assert!(o.stdout.contains(says), "{says}: {}", o.stdout);
    }
    assert_eq!(s.current(), Some(json!(["partner", "partner"])));
    assert_eq!(s.asked(), [step(SWITCH, session_token(0))]);

    s.does(&["api", "GET", THERE]).await;
    let o = s.does(&["project", "list", "-o", "json"]).await;
    assert_eq!(o.stderr, "", "a read says nothing");
    let there = get(THERE);
    let listed = format!("{there}?page_size=100");
    let sent = s.asked();
    assert_eq!(sent[0], step(&there, switch_token(1)));
    assert_eq!(sent[1].1, switch_token(1));
    assert!(sent[1].0.starts_with(&there), "{listed}: {sent:?}");

    let o = s.does(&["org", "switch", "acme"]).await;
    assert!(
        o.stdout.contains("now in acme as ada (session acme)"),
        "{}",
        o.stdout
    );
    assert_eq!(s.current(), Some(json!(["acme", "acme"])));
    assert_eq!(s.sent(), []);
    s.does(&HERE).await;
    assert_eq!(s.asked(), [step(&get(PROJECTS), session_token(0))]);

    s.does(&SWITCH_THERE).await;
    s.sent();
    s.does(&["org", "switch", "third", "--as", "work"]).await;
    assert_eq!(s.current(), Some(json!(["work", "third"])));
    assert_eq!(s.asked(), [step(SWITCH, session_token(0))]);
    let home = json!({"session": "acme", "organization": "acme"});
    assert_eq!(s.kept_as("work")["home"], home);

    s.does(&["org", "switch", "--none"]).await;
    assert_eq!(s.current(), None);
    s.does(&["--session", "work", "logout"]).await;
    s.does(&["--session", "partner", "logout"]).await;
    s.sent();
    s.run(&NODES).await;
    let by_key = (get("/v1/platform/nodes"), String::new(), true);
    assert_eq!(s.sent(), [by_key]);
    s.does(&["whoami"]).await;
    assert_eq!(s.asked(), [step(&get(WHOAMI), session_token(0))]);
}

/// An option, then a variable, then the current session, then the administrator's key, then the only one.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_acts_with_the_first_of_five() {
    let s = Signed::new(3600).await;
    s.takes_the_key(3600);
    s.does(&["org", "switch", "acme"]).await;
    s.also("work", |_| {});
    s.has_an_administrator_s_key();
    let used = async |variable: Option<(&str, &str)>, args: &[&str]| {
        s.sent();
        let o = match variable {
            Some(variable) => s.run_with(variable, args).await,
            None => s.run(args).await,
        };
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
        s.sent().remove(0)
    };
    let here = get(PROJECTS);
    let by_session = (here.clone(), session_token(0), false);
    let by_key = (here, String::new(), true);
    let with = |option: [&'static str; 2]| [&option[..], &HERE].concat();
    let (key, session) = (["--key-file", "deploy.pem"], ["--session", "work"]);
    let (key_variable, session_variable) = (
        ("TORNGAT_KEY_FILE", "deploy.pem"),
        ("TORNGAT_SESSION", "work"),
    );
    assert_eq!(used(Some(session_variable), &with(key)).await, by_key);
    assert_eq!(used(Some(key_variable), &with(session)).await, by_session);
    assert_eq!(used(Some(key_variable), &HERE).await, by_key);
    let two = [&key[..], &session, &HERE].concat();
    s.sends_nothing(&two, &["not both"]).await;

    // By a variable: `work` is asked, and not the current one, which is another one now.
    std::fs::remove_file(s.path("acme.json")).unwrap();
    assert_eq!(used(Some(session_variable), &HERE).await, by_session);
    // The current one before the key and the only session there is.
    s.sends_nothing(&HERE, &["the current session acme is gone"])
        .await;
    s.does(&["org", "switch", "--none"]).await;
    assert_eq!(used(None, &HERE).await, by_session);
}

/// Where the current session is over, gone or another one, the command fails and says what to do: no other
/// session and no key file is used, though both are there.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_takes_the_place_of_the_current_session() {
    let s = Signed::new(3600).await;
    s.has_an_administrator_s_key();
    s.does(&SWITCH_THERE).await;
    s.does(&["org", "switch", "acme"]).await;
    let pointer = s.current();
    let tokens_of = |sent: &[(String, String)]| -> Vec<String> {
        sent.iter().map(|(_, token)| token.clone()).collect()
    };

    // The person's own is over, by the clock and by the API's word.
    let whole = s.kept();
    let mut over = s.session(&session_token(0), ahead(-5));
    over["refresh"] = Value::Null;
    over.as_object_mut().unwrap().remove("ends");
    s.keep(&over);
    let says = [
        "the current session acme is over",
        "`torngat login --organization acme`",
    ];
    s.sends_nothing(&HERE, &says).await;
    over["until"] = json!(ahead(3600).format(&Rfc3339).unwrap());
    s.keep(&over);
    let held = s.state().sessions.remove(&session_token(0)).unwrap();
    let o = s.run(&HERE).await;
    assert_eq!(o.code, 1);
    for says in says {
        assert!(o.stderr.contains(says), "{says}: {}", o.stderr);
    }
    assert_eq!(tokens_of(&s.asked()), [session_token(0)]);

    // Of a local user, and under another name.
    s.also("work", |s| {
        s["whose"] = json!({"kind": "local_user", "uid": "uid-of-marie", "user_name": "marie"});
        s["until"] = json!(ahead(-5).format(&Rfc3339).unwrap());
    });
    let o = s
        .does(&["--session", "work", "org", "switch", "acme"])
        .await;
    let says = "now in acme as marie (session work)";
    assert!(o.stdout.contains(says), "{}", o.stdout);
    let says = "`torngat --session work login --organization acme --user`";
    s.sends_nothing(&HERE, &[says]).await;
    std::fs::remove_file(s.path("work.json")).unwrap();
    s.sends_nothing(&HERE, &["the current session work is gone"])
        .await;

    // Another one that has the name since.
    s.keep(&whole);
    s.state().sessions.insert(session_token(0), held);
    s.does(&["--session", "acme", "org", "switch", "acme"])
        .await;
    assert_eq!(s.current(), pointer);
    let gone = [
        "the current session acme is gone",
        "`torngat org switch ORG`",
        "--none`",
    ];
    let ca = torngat_pki::Ca::generate().unwrap();
    for (field, other) in [
        ("organization", json!("partner")),
        ("ca", json!(kept_ca(&ca))),
        ("whose", json!({"kind": "emergency"})),
        // Another person, of the same provider, of another one, and a local user.
        ("whose", provider("https://idp.test", "bob")),
        ("whose", provider("https://other.test", "ada")),
        ("whose", json!({"kind": "local_user", "uid": "ada"})),
    ] {
        s.also("acme", |s| s[field] = other);
        s.sends_nothing(&HERE, &gone).await;
        s.sends_nothing(&["logout"], &gone).await;
        s.keep(&whole);
    }
    // The same person's next sign-in is the current one still.
    s.also("acme", |s| {
        s["whose"]["client_id"] = json!("torngat-cli-2");
        s["refresh"] = Value::Null;
    });
    s.does(&HERE).await;
    s.sent();
    s.keep(&whole);
    // A file that others can open is not taken for one that is gone.
    let open = |mode| std::fs::set_permissions(s.path("acme.json"), Permissions::from_mode(mode));
    open(0o644).unwrap();
    s.sends_nothing(&HERE, &["is open to other users"]).await;
    open(0o600).unwrap();
    assert_eq!(s.current(), pointer);

    // What says which one is current cannot be used.
    let right = std::fs::read(s.pointer()).unwrap();
    let mut later: Value = serde_json::from_slice(&right).unwrap();
    later["version"] = json!(2);
    for bad in ["", "{}", &later.to_string()] {
        std::fs::write(s.pointer(), bad).unwrap();
        let says = ["torngat/current does not say", "--none`"];
        s.sends_nothing(&HERE, &says).await;
        s.sends_nothing(&NODES, &says).await;
        s.sends_nothing(&["logout"], &says).await;
        assert!(s.path("acme.json").exists());
    }
    // Nor is a link to nothing taken for no file.
    std::fs::remove_file(s.pointer()).unwrap();
    std::os::unix::fs::symlink("nowhere", s.pointer()).unwrap();
    for args in [&HERE, &NODES] {
        s.sends_nothing(args, &["torngat/current does not say"])
            .await;
    }
    // Whose it was is not known: a switch goes on with the session that is named, and no other.
    let here = ["org", "switch", "acme"];
    s.sends_nothing(&here, &["does not say", "`torngat --session NAME org"])
        .await;
    s.does(&[&["--session", "acme"], &here[..]].concat()).await;
    assert_eq!(std::fs::read(s.pointer()).unwrap(), right);
    s.does(&HERE).await;
}

/// What a session at another organization says once it is over: the sign-in that it was made of is over or
/// gone, or one of the two organizations lets nobody in any more.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_that_is_over_says_how_to_go_on() {
    let s = Signed::new(3600).await;
    s.has_an_administrator_s_key();
    s.does(&SWITCH_THERE).await;
    let there = ["api", "GET", THERE];
    let mut kept = s.switch_kept();
    kept["until"] = json!(ahead(-5).format(&Rfc3339).unwrap());
    write_private(&s.path("partner.json"), kept.to_string().as_bytes());

    s.state().not_yet.push_back((403, None));
    let o = s.run(&there).await;
    assert_eq!(o.code, 1);
    for says in ["not this one", "`torngat org switch acme` to go back"] {
        assert!(o.stderr.contains(says), "{says}: {}", o.stderr);
    }

    let says = [
        "made of your sign-in at acme, which is over",
        "`torngat login --organization acme`",
        "then `torngat org switch partner`",
    ];
    let mut over = s.session(&session_token(0), ahead(-5));
    over["refresh"] = Value::Null;
    s.keep(&over);
    s.sends_nothing(&there, &says).await;
    std::fs::remove_file(s.path("acme.json")).unwrap();
    s.sends_nothing(&there, &says).await;
    assert_eq!(s.current(), Some(json!(["partner", "partner"])));
}

/// The platform is not reached with a customer's session that is current: nothing is sent, and the
/// administrator's key that is there is named, not used.
#[tokio::test(flavor = "multi_thread")]
async fn a_current_session_reaches_no_platform_command() {
    let s = Signed::new(3600).await;
    s.does(&SWITCH_THERE).await;
    let says =
        "the current session partner is of a customer organization and reaches no platform command";
    s.sends_nothing(&NODES, &[says, "`--key-file FILE`"]).await;
    let key = s.has_an_administrator_s_key();
    let with = format!("`--key-file {}`", key.display());
    let (new, _) = torngat_pki::admin::new_admin_key("new").unwrap();
    write_private(&s.e.dir.path().join("new.pem"), new.as_bytes());
    for args in [
        &NODES[..],
        &["node", "list"],
        &["api", "DELETE", "/v1/platform/nodes/n1"],
        &["api", "GET", "/v1/orgs/system/projects"],
        &["org", "delete", "acme", "--confirm", "acme"],
        &[
            "admin-key",
            "replace",
            "--new-key-file",
            "new.pem",
            "--name",
            "new",
        ],
    ] {
        s.sends_nothing(args, &[says, &with]).await;
    }
    let key = key.to_str().unwrap();
    s.run(&[&["--key-file", key], &NODES[..]].concat()).await;
    let by_key = (get("/v1/platform/nodes"), String::new(), true);
    assert_eq!(s.sent(), [by_key]);
}

/// The organization that a command names goes before the current one: a session made of the same sign-in is
/// used for that command. Without one it sends nothing; another person's is not used.
#[tokio::test(flavor = "multi_thread")]
async fn an_organization_that_is_named_goes_before_the_current_one() {
    let s = Signed::new(3600).await;
    s.does(&["org", "switch", "third"]).await;
    s.does(&SWITCH_THERE).await;
    s.sent();
    let of = |org: &str| format!("/v1/orgs/{org}/projects");
    let used = async |org: &str, token: String| {
        let o = s.does(&["project", "list", "--org", org]).await;
        assert_eq!(o.stderr, "");
        let sent = s.asked();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].0.starts_with(&get(&of(org))), "{sent:?}");
        assert_eq!(sent[0].1, token);
    };
    used("acme", session_token(0)).await;
    used("third", switch_token(1)).await;
    used("partner", switch_token(2)).await;
    assert_eq!(s.current(), Some(json!(["partner", "partner"])));
    // The line says where, and with which one.
    let o = s.does(&["api", "POST", &of("third")]).await;
    assert_eq!(o.stderr, "organization: third (session third)\n");
    s.sent();

    let none = |org: &str| {
        [
            format!("no session at {org}"),
            "torngat org switch".to_owned(),
        ]
    };
    let named = ["project", "list", "--org", "other"];
    s.sends_nothing(&named, &none("other").each_ref().map(String::as_str))
        .await;
    // A person's own at that organization, whom the current one has nothing to do with.
    s.also("elsewhere", |s| s["organization"] = json!("other"));
    s.sends_nothing(&named, &none("other").each_ref().map(String::as_str))
        .await;
    // The sign-in at home is another person's since.
    s.also("acme", |s| s["whose"]["subject"] = json!("bob"));
    let named = ["project", "list", "--org", "acme"];
    s.sends_nothing(&named, &none("acme").each_ref().map(String::as_str))
        .await;
    // Two that would do.
    std::fs::copy(s.path("third.json"), s.path("three.json")).unwrap();
    let named = ["project", "list", "--org", "third"];
    s.sends_nothing(&named, &["several sessions at third"])
        .await;
}

/// A project of the variable was perhaps set before the switch: of another organization than the current
/// one it is refused, and typed it is used.
#[tokio::test(flavor = "multi_thread")]
async fn a_project_of_the_variable_is_not_of_another_organization() {
    let s = Signed::new(3600).await;
    s.does(&SWITCH_THERE).await;
    s.sent();
    let old = ("TORNGAT_PROJECT", "acme/web");
    for args in [
        &["volume", "list"][..],
        &["network", "delete", "lan"],
        &["volume", "resize", "data", "--size-gib", "2"],
        &["instance", "stop", "vm"],
        &["instance", "console", "vm"],
        &["operation", "list"],
        &["access", "list"],
        &["access", "grant", "viewer", "user:local/marie"],
        &["tag", "attach", "env=dev"],
    ] {
        let o = s.run_with(old, args).await;
        assert_eq!(o.code, 1, "{args:?}: {}", o.stdout);
        let says = "TORNGAT_PROJECT names a project of acme, and the current session is of partner";
        assert!(o.stderr.contains(says), "{args:?}: {}", o.stderr);
        assert_eq!(s.sent(), [], "{args:?}");
    }
    let typed = ["--project", "acme/web", "volume", "list"];
    for (variable, args, token) in [
        (old, &typed[..], session_token(0)),
        (
            ("TORNGAT_PROJECT", "partner/web"),
            &["volume", "list"],
            switch_token(1),
        ),
        // It names no project.
        (old, &["project", "list"], switch_token(1)),
        (
            old,
            &["--session", "acme", "volume", "list"],
            session_token(0),
        ),
    ] {
        let o = s.run_with(variable, args).await;
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
        assert_eq!(s.asked().remove(0).1, token, "{args:?}");
    }
}

/// What deletes, gives or takes away has its organization typed: that of the current session is not taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_never_takes_the_organization_of_the_current_session() {
    let s = Signed::new(3600).await;
    s.does(&["org", "switch", "acme"]).await;
    for args in [
        &["project", "delete", "web"][..],
        &["folder", "delete", "web"],
        &["user", "delete", "marie"],
        &["group", "delete", "team"],
        &["service-account", "delete", "app"],
        &["provider", "delete", "corp"],
        &["external-org", "delete", "partner"],
        &["deny-rule", "delete", "one"],
        &["custom-constraint", "delete", "one"],
        &["custom-constraint", "delete-all"],
        &["tag", "key", "delete", "env"],
        &["tag", "detach", "env"],
        &["access", "revoke", "viewer", "user:local/marie"],
        &["access", "grant", "viewer", "user:local/marie"],
        &["volume", "delete", "data"],
        &["network", "delete", "lan"],
    ] {
        s.sends_nothing(args, &[]).await;
    }
    s.does(&["deny-rule", "delete", "acme/one"]).await;
    assert_eq!(s.sent().len(), 1);
}

/// Without a current session, or beside another one, `--org` is needed as ever.
#[tokio::test(flavor = "multi_thread")]
async fn who_does_not_act_with_the_current_session_says_the_organization() {
    let s = Signed::new(3600).await;
    s.takes_the_key(3600);
    let list = ["project", "list"];
    let needed = async |args: &[&str]| {
        let o = s.sends_nothing(args, &["--org <ORG>"]).await;
        assert_eq!(o.code, 2);
        // What comes after it names the variables that are set.
        o.stderr.split_once("\n\nUsage").unwrap().0.to_owned()
    };
    let before = needed(&list).await;
    assert_eq!(s.current(), None);
    s.does(&["org", "switch", "acme"]).await;
    s.does(&list).await;
    for with in [["--session", "acme"], ["--key-file", "deploy.pem"]] {
        assert_eq!(needed(&[&with[..], &list].concat()).await, before);
    }
    let variable = ("TORNGAT_SESSION", "acme");
    let o = s.run_with(variable, &list).await;
    assert_eq!(o.code, 2);
    assert!(o.stderr.starts_with(&before), "{}", o.stderr);
    assert_eq!(s.sent().len(), 0);
}

/// Signed out, the person is nowhere: neither the session nor the key that is still there takes the place.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_sign_out_of_the_current_session_nothing_is_used() {
    let s = Signed::new(3600).await;
    s.has_an_administrator_s_key();
    s.does(&SWITCH_THERE).await;
    s.sent();
    let o = s.does(&["logout"]).await;
    assert_eq!(o.stdout, "session partner removed\n");
    for says in [
        "no other takes its place",
        "`torngat org switch ORG`",
        "--none`",
    ] {
        assert!(o.stderr.contains(says), "{says}: {}", o.stderr);
    }
    assert_eq!(s.asked(), [step(LEAVE, switch_token(1))]);
    assert!(s.path("acme.json").exists() && !s.path("partner.json").exists());
    assert_eq!(s.current(), Some(json!(["partner", "partner"])));
    let gone = "the current session partner is gone";
    for args in [
        &HERE[..],
        &["api", "GET", THERE],
        &NODES,
        &["whoami"],
        &["logout"],
    ] {
        s.sends_nothing(args, &[gone]).await;
    }
    assert!(s.path("acme.json").exists());
    // The person goes on where they say.
    s.does(&["org", "switch", "acme"]).await;
    s.does(&HERE).await;
    // By its name too, it is said that it was the current one; and not of another one.
    s.does(&SWITCH_THERE).await;
    s.also("work", |_| {});
    let o = s.does(&["--session", "work", "logout"]).await;
    assert_eq!(o.stderr, "");
    let o = s.does(&["--session", "partner", "logout"]).await;
    let says = "note: partner was the current session, and no other takes its place";
    assert!(o.stderr.contains(says), "{}", o.stderr);
}

/// A switch that is refused, or that fails, changes nothing of where commands act.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_that_fails_leaves_the_current_session() {
    let s = Signed::new(3600).await;
    s.state().not_yet.push_back((403, None));
    let o = s.run(&SWITCH_THERE).await;
    assert_eq!((o.code, s.current()), (1, None), "{}", o.stderr);
    s.does(&["org", "switch", "acme"]).await;
    let current = s.current();
    s.state().not_yet.push_back((403, None));
    let o = s.run(&SWITCH_THERE).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("not this one"), "{}", o.stderr);
    assert_eq!(s.current(), current);
    s.sent();
    for (name, value) in [
        ("TORNGAT_SESSION", "acme"),
        ("TORNGAT_KEY_FILE", "deploy.pem"),
    ] {
        let o = s.run_with((name, value), &SWITCH_THERE).await;
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains(&format!("{name} is set")), "{}", o.stderr);
        assert_eq!(s.sent(), []);
    }
    let key = [&["--key-file", "deploy.pem"], &SWITCH_THERE[..]].concat();
    s.sends_nothing(&key, &["not a key file"]).await;

    // Those that are used by their name alone.
    s.takes_the_key(3600);
    s.does(&[&BY_KEY[..], &["--as", "service"]].concat()).await;
    s.also("acme-super-admin", |s| {
        s["whose"] = json!({"kind": "emergency"})
    });
    for (name, org) in [("service", "partner"), ("acme-super-admin", "acme")] {
        let named = ["--session", name, "org", "switch", org];
        s.sends_nothing(&named, &["never is the current one"]).await;
    }
    assert_eq!(s.current(), current);
    // Two of the person's own there, and none of them current: one is to be named.
    s.does(&["org", "switch", "--none"]).await;
    s.also("work", |_| {});
    let here = ["org", "switch", "acme"];
    s.sends_nothing(&here, &["acme", "work", "--session"]).await;
    assert_eq!(s.current(), None);
}

/// Of two at once the later one counts, and no command reads half of it.
#[tokio::test(flavor = "multi_thread")]
async fn two_switches_at_once_leave_a_whole_file() {
    let s = Signed::new(3600).await;
    s.also("work", |s| s["organization"] = json!("third"));
    s.does(&["--session", "acme", "org", "switch", "acme"])
        .await;
    let either = [json!(["acme", "acme"]), json!(["work", "third"])];
    for _ in 0..5 {
        let of = |name: &str, org: &str| {
            let args = ["--session", name, "org", "switch", org];
            output(s.command(&s.api, &args))
        };
        let read = output(s.command(&s.api, &["api", "GET", WHOAMI]));
        let (one, other, read) = tokio::join!(of("acme", "acme"), of("work", "third"), read);
        assert_eq!(
            (one.code, other.code),
            (0, 0),
            "{}{}",
            one.stderr,
            other.stderr
        );
        assert!(!read.stderr.contains("does not say"), "{}", read.stderr);
        let current = s.current().unwrap();
        assert!(either.contains(&current), "{current}");
        assert!(!s.path("../current.new").exists());
    }
}

/// Every change says first, once, in which organization it is made and with what, on standard error alone;
/// what changes nothing says nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_says_its_organization_once_and_a_read_does_not() {
    let s = Signed::new(3600).await;
    s.takes_the_key(3600);
    s.does(&SWITCH_THERE).await;
    s.state().sessions.insert(String::new(), ahead(3600));
    let by_session = "organization: partner (session partner)\n";
    let by_key =
        "organization: partner (key in the file given to --key-file or TORNGAT_KEY_FILE)\n";
    for (method, says) in [
        ("POST", true),
        ("PATCH", true),
        ("PUT", true),
        ("DELETE", true),
        ("GET", false),
        ("HEAD", false),
    ] {
        for (with, line) in [
            (&[][..], by_session),
            (&["--key-file", "deploy.pem"], by_key),
        ] {
            let o = s.run(&[with, &["api", method, THERE]].concat()).await;
            assert_eq!(o.stderr, if says { line } else { "" }, "{method}");
            assert_eq!(o.code, 0, "{method}");
            if method != "HEAD" {
                assert_eq!(o.json(), serde_json::from_str::<Value>(OBJECT).unwrap());
            }
        }
    }
    // It reads, then changes: said for the change. It fails later: said before.
    let o = s.run(&["provider", "enable", "partner/corp"]).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, by_session));
    s.state().sessions.clear();
    let o = s.run(&["api", "POST", THERE]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.starts_with(by_session), "{}", o.stderr);
    assert_eq!(
        o.stderr.matches("organization: ").count(),
        1,
        "{}",
        o.stderr
    );
}

/// Whoever never switches has no current session: no other command makes one.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_switch_makes_a_session_the_current_one() {
    let s = Signed::new(3600).await;
    s.takes_the_key(3600);
    s.does(&BY_KEY).await;
    s.does(&["--session", "acme", "whoami"]).await;
    s.does(&["--session", "partner", "logout"]).await;
    assert_eq!(s.current(), None);
    s.does(&["org", "switch", "acme"]).await;
    s.does(&BY_KEY).await;
    assert_eq!(s.current(), Some(json!(["acme", "acme"])));
}
