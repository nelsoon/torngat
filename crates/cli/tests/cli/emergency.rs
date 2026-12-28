//! `torngat login --emergency`: the real binary, with the test as the platform's sign-in page.

use super::*;

/// What a code is made of, and what `checked_output` finds in an output.
const GOOD: &str = "eyJ.program-secret";
const PAGE: &str = "https://signin.example.com";

/// A sign-in as the emergency account under way.
struct Waits {
    login: Login,
    port: String,
    hash: String,
}

impl Signed {
    fn emergency_command(&self, more: &[&str]) -> Command {
        let args = "login --organization acme --emergency --no-browser --sign-in";
        let args: Vec<&str> = args.split(' ').chain([PAGE]).collect();
        self.command(&self.api, &[&args, more].concat())
    }

    fn emergency(&self, more: &[&str]) -> Waits {
        let login = self.begin(self.emergency_command(more));
        let at = login.url().strip_prefix(PAGE).unwrap().to_owned();
        let parts: Vec<&str> = at.split('/').collect();
        let ["", "#acme", "program", port, hash] = parts[..] else {
            panic!("{at}")
        };
        assert_eq!(hash.len(), 43);
        let (port, hash) = (port.to_owned(), hash.to_owned());
        Waits { login, port, hash }
    }

    /// Its passkey was shown on the page: the API takes `code` with the secret of `w`.
    fn shown(&self, w: &Waits, code: &str) {
        let hash = w.hash.clone();
        self.state().codes.insert(code.to_owned(), hash);
    }

    fn kept_as(&self, name: &str) -> Value {
        let file = self.path(&format!("{name}.json"));
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap()
    }

    /// Signs in as the emergency account, whole.
    fn signs_in_as_emergency(&self, more: &[&str]) -> Out {
        let w = self.emergency(more);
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
async fn the_emergency_sign_in_leaves_the_person_s_file() {
    let s = Signed::new(3600).await;
    let before = s.kept();
    let w = s.emergency(&[]);
    s.shown(&w, GOOD);
    // Nothing is asked of the API before the page is done.
    assert_eq!(s.sent(), []);
    let page = w.post(GOOD);
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    // The browser is sent nowhere, and the code is not shown again.
    assert!(!page.to_lowercase().contains("location:"), "{page}");
    assert!(!page.contains(GOOD), "{page}");
    for header in ["no-store", "no-referrer", "default-src 'none'"] {
        assert!(page.contains(header), "{page}");
    }
    let o = w.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
    let said = "signed in to acme as its emergency account, session acme-emergency, until ";
    assert!(o.stdout.contains(said), "{}", o.stdout);

    assert_eq!(s.kept(), before);
    let kept = s.kept_as("acme-emergency");
    let whole = json!({"version": 3, "ca": before["ca"], "apis": [s.api], "organization": "acme",
        "whose": {"kind": "emergency"}, "token": session_token(1), "until": kept["until"]});
    assert_eq!(kept, whole);
    assert_eq!(s.sent(), [(REDEEM.to_owned(), String::new(), false)]);
}

/// A person's session goes before the emergency account's, which is used only when it is alone or named.
#[tokio::test(flavor = "multi_thread")]
async fn an_emergency_session_is_chosen_by_its_name_beside_another() {
    let s = Signed::new(3600).await;
    let person = s.kept()["token"].as_str().unwrap().to_owned();
    s.signs_in_as_emergency(&[]);
    s.sent();
    let get = ["api", "GET", PROJECTS];
    let asked = |token: &str| [(format!("GET {PROJECTS}"), token.to_owned(), false)];
    let as_emergency = "as the emergency account of acme, until ";

    let o = s.run(&get).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!o.stderr.contains(as_emergency), "{}", o.stderr);
    assert_eq!(s.sent(), asked(&person));
    let o = s
        .run(&[&["--session", "acme-emergency"], &get[..]].concat())
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stderr.contains(as_emergency), "{}", o.stderr);
    assert_eq!(s.sent(), asked(&session_token(1)));

    // Two of people are still for the person to choose from, and so are two of emergency accounts.
    std::fs::copy(s.path("acme.json"), s.path("work.json")).unwrap();
    let o = s.run(&get).await;
    assert!(
        o.stderr.contains("(acme, acme-emergency, work)"),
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
    assert!(o.stderr.contains(as_emergency), "{}", o.stderr);
    assert_eq!(s.sent(), asked(&session_token(1)));
    std::fs::copy(s.path("acme-emergency.json"), s.path("other.json")).unwrap();
    let o = s.run(&get).await;
    assert!(o.stderr.contains("(acme-emergency, other)"), "{}", o.stderr);
    std::fs::remove_file(s.path("other.json")).unwrap();
    s.sent();
    let o = s.run(&["logout"]).await;
    assert_eq!(o.stdout, "session acme-emergency removed\n", "{}", o.stderr);
    assert_eq!(s.sent(), [(END.to_owned(), session_token(1), false)]);
}

/// Whatever else comes to the port is no code; and a code that does not hold, which anybody on the machine can
/// send, is waited past.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_that_does_not_hold_is_waited_past() {
    let s = Signed::new(3600).await;
    let w = s.emergency(&[]);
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

/// Refused before a passkey is asked for: a file that is a person's, a name that cannot be, options that are
/// for a provider.
#[tokio::test(flavor = "multi_thread")]
async fn an_emergency_sign_in_takes_no_other_session_s_name() {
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
    let taken = "that is not the emergency account's: give this one another name with --session";
    refused(s.emergency_command(&["--session", "acme"]), taken).await;
    let long = "a".repeat(60);
    let args = [
        "login",
        "--emergency",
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
        refused(s.emergency_command(&more), "cannot be used with").await;
    }
    let args = ["login", "--organization", "acme", "--emergency"];
    refused(s.command(&s.api, &args), "--sign-in").await;
    let args = "login --organization system --emergency --sign-in https://signin.example.com";
    let args: Vec<&str> = args.split(' ').collect();
    refused(s.command(&s.api, &args), "Nothing was contacted").await;
    assert_eq!(s.kept(), before);
    assert_eq!(s.sent(), []);

    // Its own is replaced, and the one before is ended; under another name it is kept beside.
    s.signs_in_as_emergency(&[]);
    s.sent();
    s.signs_in_as_emergency(&[]);
    let redeem = (REDEEM.to_owned(), String::new(), false);
    assert_eq!(
        s.sent(),
        [redeem, (END.to_owned(), session_token(1), false)]
    );
    s.signs_in_as_emergency(&["--session", "safe"]);
    assert_eq!(s.kept_as("safe")["token"], session_token(3));
    assert_eq!(s.kept(), before);
}
