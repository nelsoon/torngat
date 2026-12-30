//! `torngat login --super-admin` and `--user`: the real binary, with the test as the platform's sign-in page.

use super::*;

/// What a code is made of, and what `checked_output` finds in an output.
const GOOD: &str = "eyJ.program-secret";
const PAGE: &str = "https://signin.example.com";

/// A sign-in with a passkey under way.
struct Waits {
    login: Login,
    port: String,
    hash: String,
}

impl Signed {
    fn super_admin_command(&self, more: &[&str]) -> Command {
        self.passkey_command("--super-admin", more)
    }

    /// The sign-in as the `account`, `--super-admin` or `--user`.
    fn passkey_command(&self, account: &str, more: &[&str]) -> Command {
        let args = ["login", "--organization", "acme", account, "--no-browser"];
        let args = [&args[..], &["--sign-in", PAGE], more].concat();
        self.command(&self.api, &args)
    }

    fn super_admin(&self, more: &[&str]) -> Waits {
        self.waits("--super-admin", more)
    }

    fn waits(&self, account: &str, more: &[&str]) -> Waits {
        let login = self.begin(self.passkey_command(account, more));
        let at = login.url().strip_prefix(PAGE).unwrap().to_owned();
        let parts: Vec<&str> = at.split('/').collect();
        let (redeem, of) = match account {
            "--user" => (REDEEM_USER, &["user"][..]),
            _ => (REDEEM, &[][..]),
        };
        let ["", "#acme", "program", port, hash, ref whose @ ..] = parts[..] else {
            panic!("{at}")
        };
        assert_eq!(*whose, *of);
        assert_eq!(hash.len(), 43);
        // The API was asked first, with no code, whether it takes one.
        let asked = self.state().api.pop();
        assert_eq!(asked, Some((redeem.to_owned(), String::new(), false)));
        let (port, hash) = (port.to_owned(), hash.to_owned());
        Waits { login, port, hash }
    }

    /// Its passkey was shown on the page: the API takes `code` with the secret of `w`.
    fn shown(&self, w: &Waits, code: &str) {
        let hash = w.hash.clone();
        self.state().codes.insert(code.to_owned(), hash);
    }

    /// Signs in as the super admin, whole.
    fn signs_in_as_super_admin(&self, more: &[&str]) -> Out {
        self.signs_in_by_passkey("--super-admin", more)
    }

    fn signs_in_by_passkey(&self, account: &str, more: &[&str]) -> Out {
        let w = self.waits(account, more);
        self.shown(&w, GOOD);
        w.post(GOOD);
        let o = w.end();
        assert_eq!(o.code, 0, "{}", o.stderr);
        o
    }
}

impl Waits {
    /// What the command answers to `request`.
    fn sends(&self, request: &str) -> String {
        let at = format!("127.0.0.1:{}", self.port);
        let mut tcp = std::net::TcpStream::connect(at).unwrap();
        tcp.write_all(request.as_bytes()).unwrap();
        let mut page = String::new();
        // It may close before it read all of a form that is too long.
        let _ = tcp.read_to_string(&mut page);
        page
    }

    fn form(&self, host: &str, body: &str) -> String {
        self.sends(&format!(
            "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    }

    /// The page's form with `code`.
    fn post(&self, code: &str) -> String {
        self.form(&format!("127.0.0.1:{}", self.port), &format!("code={code}"))
    }

    fn end(mut self) -> Out {
        let mut stderr = self.login.said.replace(&self.hash, "");
        self.login.stderr.read_to_string(&mut stderr).unwrap();
        let mut stdout = String::new();
        let mut out = self.login.child.stdout.take().unwrap();
        out.read_to_string(&mut stdout).unwrap();
        let code = self.login.child.wait().unwrap().code().unwrap();
        checked_output(Out {
            code,
            stdout,
            stderr,
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_super_admin_sign_in_leaves_the_person_s_file() {
    let s = Signed::new(3600).await;
    let before = s.kept();
    let w = s.super_admin(&[]);
    s.shown(&w, GOOD);
    // Nothing is asked of the API before the page is done.
    assert_eq!(s.sent(), []);
    let page = w.post(GOOD);
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    // Only the command knows what the API says to the code.
    assert!(page.contains("Go back to the terminal"), "{page}");
    assert!(!page.to_lowercase().contains("signed in"), "{page}");
    // The browser is sent nowhere, and the code is not shown again.
    assert!(!page.to_lowercase().contains("location:"), "{page}");
    assert!(!page.contains(GOOD), "{page}");
    for header in ["no-store", "no-referrer", "default-src 'none'"] {
        assert!(page.contains(header), "{page}");
    }
    let o = w.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
    let said = "signed in to acme as its super admin, session acme-super-admin, until ";
    assert!(o.stdout.contains(said), "{}", o.stdout);

    assert_eq!(s.kept(), before);
    let kept = s.kept_as("acme-super-admin");
    let whole = json!({"version": 3, "ca": before["ca"], "apis": [s.api], "organization": "acme",
        "whose": {"kind": "emergency"}, "token": session_token(1), "until": kept["until"],
        "refresh": null});
    assert_eq!(kept, whole);
    assert_eq!(s.sent(), [(REDEEM.to_owned(), String::new(), false)]);
}

/// A local user's sign-in is the current session where there is one; the super admin's never, so that an
/// emergency does not move the person's commands.
#[tokio::test(flavor = "multi_thread")]
async fn a_super_admin_s_sign_in_is_never_the_current_session() {
    let s = Signed::new(3600).await;
    assert_eq!(s.run(&["org", "switch", "acme"]).await.code, 0);
    let first = Some(json!(["acme", "acme"]));
    for more in [&[][..], &["--session", "work"]] {
        let o = s.signs_in_as_super_admin(more);
        assert!(!o.stderr.contains("current session"), "{}", o.stderr);
        assert_eq!(s.current(), first);
    }
    let o = s.signs_in_by_passkey("--user", &["--session", "marie"]);
    assert!(
        o.stderr.contains("marie is the current session now"),
        "{}",
        o.stderr
    );
    assert_eq!(s.current(), Some(json!(["marie", "acme"])));
}

/// A person's session goes before the super admin's, which is used only when it is alone or named.
#[tokio::test(flavor = "multi_thread")]
async fn a_super_admin_session_is_chosen_by_its_name_beside_another() {
    let s = Signed::new(3600).await;
    let person = s.kept()["token"].as_str().unwrap().to_owned();
    s.signs_in_as_super_admin(&[]);
    s.sent();
    let get = ["api", "GET", PROJECTS];
    let asked = |token: &str| [(format!("GET {PROJECTS}"), token.to_owned(), false)];
    let as_super_admin = "as the super admin of acme, until ";

    let o = s.run(&get).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!o.stderr.contains(as_super_admin), "{}", o.stderr);
    assert_eq!(s.sent(), asked(&person));
    let o = s
        .run(&[&["--session", "acme-super-admin"], &get[..]].concat())
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stderr.contains(as_super_admin), "{}", o.stderr);
    assert_eq!(s.sent(), asked(&session_token(1)));

    // Two of people are still for the person to choose from, and so are two of super admin accounts.
    std::fs::copy(s.path("acme.json"), s.path("work.json")).unwrap();
    let o = s.run(&get).await;
    assert!(
        o.stderr.contains("(acme, acme-super-admin, work)"),
        "{}",
        o.stderr
    );
    std::fs::remove_file(s.path("work.json")).unwrap();

    // Signing out takes the person's by the same rule; then the other one is alone.
    let o = s.run(&["logout"]).await;
    assert_eq!(o.stdout, "session acme removed\n", "{}", o.stderr);
    s.sent();
    let o = s.run(&get).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stderr.contains(as_super_admin), "{}", o.stderr);
    assert_eq!(s.sent(), asked(&session_token(1)));
    std::fs::copy(s.path("acme-super-admin.json"), s.path("other.json")).unwrap();
    let o = s.run(&get).await;
    assert!(
        o.stderr.contains("(acme-super-admin, other)"),
        "{}",
        o.stderr
    );
    std::fs::remove_file(s.path("other.json")).unwrap();
    s.sent();
    let o = s.run(&["logout"]).await;
    assert_eq!(
        o.stdout, "session acme-super-admin removed\n",
        "{}",
        o.stderr
    );
    assert_eq!(s.sent(), [(END.to_owned(), session_token(1), false)]);
}

/// Whatever else comes to the port is no code; and a code that does not hold, which anybody on the machine can
/// send, is waited past.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_that_does_not_hold_is_waited_past() {
    let s = Signed::new(3600).await;
    let w = s.super_admin(&[]);
    let host = format!("127.0.0.1:{}", w.port);
    let long = format!("code={}", "a".repeat(9 << 10));
    for (host, body) in [
        ("evil.test", "code=a"),
        (host.as_str(), ""),
        (&host, "code="),
        (&host, "other=a"),
        (&host, "code=a&code=b"),
        (&host, &long),
    ] {
        let page = w.form(host, body);
        assert!(
            page.is_empty() || page.starts_with("HTTP/1.1 400"),
            "{page}"
        );
    }
    for request in [
        format!("GET /?code=a HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        format!("POST /a HTTP/1.1\r\nHost: {host}\r\nContent-Length: 6\r\n\r\ncode=a"),
    ] {
        let page = w.sends(&request);
        assert!(page.starts_with("HTTP/1.1 404"), "{page}");
    }
    assert_eq!(s.sent(), []);

    // Of another program's secret.
    s.state().codes.insert("theirs".into(), hash_of("other"));
    assert!(w.post("theirs").starts_with("HTTP/1.1 200"));
    until(|| s.state().api.len() == 1).await;
    s.shown(&w, GOOD);
    w.post(GOOD);
    let o = w.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.stderr.matches("Still waiting").count(), 1, "{}", o.stderr);
    assert_eq!(s.sent().len(), 2);
}

/// Nobody shows a passkey for nothing: where the API lets no command in so, as at a controller's own
/// address, no page is opened, and the address to give is said. What may pass does not stop it.
#[tokio::test(flavor = "multi_thread")]
async fn no_passkey_is_asked_for_where_none_lets_a_command_in() {
    let s = Signed::new(3600).await;
    s.state().to_no_code = Some(401);
    let mut cmd = s.super_admin_command(&[]);
    let o = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).output();
    let o = o.unwrap();
    let said = String::from_utf8(o.stderr).unwrap();
    assert_eq!(o.status.code(), Some(1), "{said}");
    assert!(said.contains("no passkey was asked for"), "{said}");
    assert!(said.contains("--api https://<controller>:8443"), "{said}");
    assert!(!said.contains(PAGE), "{said}");
    assert_eq!(s.sent(), [(REDEEM.to_owned(), String::new(), false)]);
    for busy in [429, 503] {
        s.state().to_no_code = Some(busy);
        s.signs_in_as_super_admin(&[]);
        s.sent();
    }
}

/// An answer that no other passkey would change ends the command.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_that_no_passkey_changes_is_not_waited_past() {
    let s = Signed::new(3600).await;
    s.state().to_a_code = Some(403);
    let w = s.super_admin(&[]);
    s.shown(&w, GOOD);
    w.post(GOOD);
    let o = w.end();
    assert_eq!(o.code, 1, "{}", o.stderr);
    assert!(o.stderr.contains("no session was given"), "{}", o.stderr);
    assert!(!o.stderr.contains("Still waiting"), "{}", o.stderr);
    assert!(!s.path("acme-super-admin.json").exists());
}

/// Refused before a passkey is asked for: a file that is a person's, a name that cannot be, options that are
/// for a provider.
#[tokio::test(flavor = "multi_thread")]
async fn a_super_admin_sign_in_takes_no_other_session_s_name() {
    let s = Signed::new(3600).await;
    let before = s.kept();
    let refused = async |mut cmd: Command, why: &str| {
        let cmd = cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let o = cmd.output().unwrap();
        let said = String::from_utf8(o.stderr).unwrap();
        assert!(!o.status.success());
        assert!(said.contains(why), "{said}");
        assert!(!said.contains("/program/"), "{said}");
    };
    let taken = "that is not the super admin's: give this one another name with --session";
    refused(s.super_admin_command(&["--session", "acme"]), taken).await;
    let long = "a".repeat(60);
    let args = [
        "login",
        "--super-admin",
        "--no-browser",
        "--sign-in",
        PAGE,
        "--organization",
        &long,
    ];
    refused(s.command(&s.api, &args), "give --session NAME").await;
    for more in [
        ["--issuer", "https://idp.test"],
        ["--client-id", "torngat-cli"],
        ["--file", FILE],
        ["--scope", "profile"],
        ["--redirect-host", "localhost"],
    ] {
        refused(s.super_admin_command(&more), "cannot be used with").await;
    }
    let args = ["login", "--organization", "acme", "--super-admin"];
    refused(s.command(&s.api, &args), "--sign-in").await;
    let args = "login --organization system --super-admin --sign-in https://signin.example.com";
    let args: Vec<&str> = args.split(' ').collect();
    refused(s.command(&s.api, &args), "Nothing was contacted").await;
    assert_eq!(s.kept(), before);
    assert_eq!(s.sent(), []);

    // Its own is replaced, and the one before is ended; under another name it is kept beside.
    s.signs_in_as_super_admin(&[]);
    s.sent();
    s.signs_in_as_super_admin(&[]);
    let redeem = (REDEEM.to_owned(), String::new(), false);
    assert_eq!(
        s.sent(),
        [redeem, (END.to_owned(), session_token(1), false)]
    );
    s.signs_in_as_super_admin(&["--session", "safe"]);
    assert_eq!(s.kept_as("safe")["token"], session_token(3));
    assert_eq!(s.kept(), before);
}

/// What `cmd`, which is refused before anybody is sent to a page, says.
fn refusal(mut cmd: Command) -> String {
    let o = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).output();
    let o = o.unwrap();
    let said = String::from_utf8(o.stderr).unwrap();
    assert!(!o.status.success(), "{said}");
    assert!(!said.contains("/program/"), "{said}");
    said
}

/// A local user signs in with their passkey as others with an identity provider: the session has the
/// organization's name, and the user is told by theirs. Their own is replaced; that of anybody else is not, a
/// local user or not, and the one just made is ended.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_user_signs_in_with_a_passkey() {
    let s = Signed::new(3600).await;
    let before = s.kept();
    let said = refusal(s.passkey_command("--user", &[]));
    let taken = "that is not a local user's: give this one another name with --session";
    assert!(said.contains(taken), "{said}");
    assert_eq!(s.sent(), []);
    assert_eq!(s.kept(), before);
    std::fs::remove_file(s.path("acme.json")).unwrap();

    let redeem = || (REDEEM_USER.to_owned(), String::new(), false);
    let ended = |n| (END.to_owned(), session_token(n), false);
    let o = s.signs_in_by_passkey("--user", &[]);
    let said = "signed in to acme as marie, session acme, until ";
    assert!(o.stdout.contains(said), "{}", o.stdout);
    let kept = s.kept();
    let whose = json!({"kind": "local_user", "uid": "uid-of-marie", "user_name": "marie"});
    assert_eq!((&kept["whose"], &kept["refresh"]), (&whose, &json!(null)));
    assert_eq!(kept["token"], session_token(1));
    assert_eq!(s.sent(), [redeem()]);
    let o = s.run(&["api", "GET", PROJECTS]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!o.stderr.contains("emergency"), "{}", o.stderr);
    let asked = (format!("GET {PROJECTS}"), session_token(1), false);
    assert_eq!(s.sent(), [asked]);

    s.signs_in_by_passkey("--user", &[]);
    assert_eq!(s.sent(), [redeem(), ended(1)]);
    let before = s.kept();
    s.state().user = "bob";
    let w = s.waits("--user", &[]);
    s.shown(&w, GOOD);
    w.post(GOOD);
    let o = w.end();
    assert_eq!(o.code, 1, "{}", o.stderr);
    let other = "of another person than the one who signed in now";
    assert!(o.stderr.contains(other), "{}", o.stderr);
    assert_eq!(s.kept(), before);
    assert_eq!(s.sent(), [redeem(), ended(3)]);
    let o = s.signs_in_by_passkey("--user", &["--session", "bob"]);
    let said = "signed in to acme as bob, session bob, until ";
    assert!(o.stdout.contains(said), "{}", o.stdout);
    assert_eq!(s.kept(), before);
}

/// A session that the API made and that is not kept is ended, by a passkey and at a provider: the file cannot be
/// written, or the answer does not say who it is. Where it does not end, how long it lasts is said.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_is_not_kept_is_ended() {
    let s = Signed::unsigned().await;
    let by_passkey = |account: &str| {
        let w = s.waits(account, &[]);
        s.shown(&w, GOOD);
        w.post(GOOD);
        w.end()
    };
    let is_refused = |o: &Out, n: usize, why: &str| {
        assert_eq!(o.code, 1, "{}", o.stderr);
        assert!(o.stderr.contains(why), "{}", o.stderr);
        let ended = (END.to_owned(), session_token(n), false);
        assert_eq!(s.sent().last(), Some(&ended));
        for name in ["acme.json", "acme-super-admin.json"] {
            assert!(!s.path(name).exists());
        }
    };

    s.state().names_no_user = true;
    let o = by_passkey("--user");
    is_refused(&o, 1, "does not say which user signed in");
    assert!(!o.stderr.contains("was not ended"), "{}", o.stderr);
    s.state().names_no_user = false;

    // Where the new file goes first.
    for name in ["acme.new", "acme-super-admin.new"] {
        std::fs::create_dir(s.path(name)).unwrap();
    }
    is_refused(&by_passkey("--user"), 2, "acme.new");
    is_refused(&by_passkey("--super-admin"), 3, "acme-super-admin.new");
    let l = s.login(&[]);
    s.signs_in(&l, &json!({}));
    l.succeed();
    is_refused(&l.end(), 4, "acme.new");

    s.state().ends_none = true;
    let o = by_passkey("--user");
    is_refused(&o, 5, "The new session was not ended");
    assert!(
        o.stderr.contains("ends by itself in 60 more minutes"),
        "{}",
        o.stderr
    );
    assert!(!o.stderr.contains('\u{1b}'), "{}", o.stderr);
}

/// Nobody is sent to their provider where the session kept is of who signed in with a passkey.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_s_sign_in_takes_no_passkey_s_session() {
    let s = Signed::unsigned().await;
    for (whose, of) in [
        (
            json!({"kind": "local_user", "uid": "uid-of-marie"}),
            "of a local user",
        ),
        (json!({"kind": "emergency"}), "of the super admin"),
    ] {
        let mut session = s.session(&session_token(0), ahead(3600));
        session["whose"] = whose;
        session["refresh"] = json!(null);
        s.keep(&session);
        let said = refusal(s.login_command(&["--no-browser"]));
        assert!(
            said.contains(&format!("there is a session acme {of}")),
            "{said}"
        );
        assert!(!said.contains("/authorize"), "{said}");
        assert_eq!((s.kept(), s.sent()), (session, vec![]));
    }
}

/// A passkey is of one account, and nothing of a provider's sign-in goes with `--user`.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_s_sign_in_takes_no_other_way_in() {
    let s = Signed::new(3600).await;
    for more in [
        &["--super-admin"][..],
        &["--issuer", "https://idp.test"],
        &["--client-id", "torngat-cli"],
        &["--file", FILE],
    ] {
        let said = refusal(s.passkey_command("--user", more));
        assert!(said.contains("cannot be used with"), "{said}");
    }
    let args = ["login", "--organization", "acme", "--user"];
    let said = refusal(s.command(&s.api, &args));
    assert!(said.contains("--sign-in"), "{said}");
    assert_eq!(s.sent(), []);
}
