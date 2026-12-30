//! `torngat login`: the real binary, with the test as the person's browser.

use std::io::{BufRead, BufReader, Read as _, Write as _};
use std::process::{Child, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::Digest as _;

use super::*;

#[path = "passkey.rs"]
mod passkey;

const CODE: &str = "code-secret+1/=";
const CLIENT_SECRET: &str = "client-secret+1/=";

/// A sign-in under way: the command waits for the browser.
struct Login {
    child: Child,
    stderr: Box<dyn BufRead>,
    /// What it said until the address, which is the last line of it.
    said: String,
}

impl Login {
    fn url(&self) -> &str {
        self.said.lines().last().unwrap()
    }

    /// The value of `name` in the address, decoded.
    fn asked(&self, name: &str) -> String {
        let query = self.url().split_once('?').unwrap().1;
        let mut fields = query.split('&').map(|f| f.split_once('=').unwrap());
        let value = fields.find(|(n, _)| *n == name).unwrap().1;
        let decoded = [("%3A", ":"), ("%2F", "/"), ("%20", " ")];
        decoded
            .iter()
            .fold(value.to_owned(), |v, (from, to)| v.replace(from, to))
    }

    /// The host and port the browser is sent to.
    fn authority(&self) -> String {
        let to = self.asked("redirect_uri");
        to.strip_prefix("http://").unwrap().to_owned()
    }

    /// The right answer, with `more` in it.
    fn answer(&self, more: &str) -> String {
        format!("/?state={}&{more}", self.asked("state"))
    }

    /// What `address` answers to the browser that is sent to `target` there.
    fn switch_at(&self, address: &str, host: &str, target: &str) -> String {
        let port = self.authority().rsplit_once(':').unwrap().1.to_owned();
        let mut tcp = std::net::TcpStream::connect(format!("{address}:{port}")).unwrap();
        write!(tcp, "GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
        let mut page = String::new();
        tcp.read_to_string(&mut page).unwrap();
        page
    }

    fn visit(&self, target: &str) -> String {
        self.switch_at("127.0.0.1", &self.authority(), target)
    }

    /// The person signed in.
    fn succeed(&self) -> String {
        self.visit(&self.answer("code=code-secret%2B1%2F%3D"))
    }

    /// What it said and wrote, without the address's random values: `eyJ`, by which
    /// `checked_output` knows a token, can be in one. Each is shorter than any token.
    fn end(mut self) -> Out {
        // Without the person's yes, it ended before the address.
        let addressed = self.url().starts_with("https://");
        let random = [("state", 43), ("nonce", 53), ("code_challenge", 43)].iter();
        let random = random.filter(|_| addressed);
        let random = random.map(|(name, len)| (self.asked(name), *len));
        let random: Vec<(String, usize)> = random.collect();
        let (mut stdout, mut stderr) = (String::new(), self.said);
        for (value, len) in random {
            assert_eq!(value.len(), len, "{value}");
            stderr = stderr.replace(&value, "");
        }
        self.stderr.read_to_string(&mut stderr).unwrap();
        let mut out = self.child.stdout.take().unwrap();
        out.read_to_string(&mut stdout).unwrap();
        let code = self.child.wait().unwrap().code().unwrap();
        checked_output(Out {
            code,
            stdout,
            stderr,
        })
    }
}

impl Signed {
    /// The provider's address: its certificate is for it.
    fn issuer(&self) -> String {
        self.endpoint.strip_suffix("/token").unwrap().to_owned()
    }

    /// The doubles, no session yet, and a provider that serves its documents.
    async fn unsigned() -> Self {
        let s = Self::new(3600).await;
        std::fs::remove_file(s.path("acme.json")).unwrap();
        s.serves("/keys", s.idp.key_set());
        s.serves("/.well-known/openid-configuration", s.document());
        s
    }

    fn document(&self) -> Value {
        let issuer = self.issuer();
        json!({"issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize?a=b"),
            "token_endpoint": self.endpoint, "jwks_uri": format!("{issuer}/keys")})
    }

    fn serves(&self, path: &str, document: Value) {
        self.state().documents.insert(path.to_owned(), document);
    }

    fn login_command(&self, more: &[&str]) -> Command {
        let issuer = self.issuer();
        let args = "login --organization acme --client-id torngat-cli --issuer";
        let args: Vec<&str> = args.split(' ').chain([issuer.as_str()]).collect();
        self.command(&self.api, &[&args, more].concat())
    }

    /// Begins a sign-in, up to where the person is in the browser.
    fn login(&self, more: &[&str]) -> Login {
        self.begin(self.login_command(&[&["--no-browser"], more].concat()))
    }

    fn begin(&self, mut cmd: Command) -> Login {
        let cmd = cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let mut stderr = Box::new(BufReader::new(child.stderr.take().unwrap()));
        let mut said = String::new();
        while !said.contains("\nhttps://") {
            assert_ne!(stderr.read_line(&mut said).unwrap(), 0, "{said}");
        }
        Login {
            child,
            stderr,
            said,
        }
    }

    /// The provider gives an ID token with `changes`, and a refresh token; the API takes the token.
    fn signs_in(&self, l: &Login, changes: &Value) -> String {
        let mut claims = json!({"iss": self.issuer(), "aud": "torngat-cli", "sub": "ada",
            "nonce": l.asked("nonce"), "iat": ahead(0).unix_timestamp(),
            "exp": ahead(43_200).unix_timestamp()});
        for (name, value) in changes.as_object().unwrap() {
            claims[name] = value.clone();
        }
        let token = self.idp.token(&claims);
        self.state().takes.insert(token.clone(), ahead(3600));
        self.renews_with(200, json!({"id_token": token, "refresh_token": REFRESH}));
        token
    }

    /// No session, and the API was not asked.
    fn keeps_nothing(&self) {
        assert!(!self.path("acme.json").exists());
        assert_eq!(self.sent(), []);
    }
}

const FILE: &str = "login.json";

/// Signing in with a login file.
impl Signed {
    fn login_file(&self) -> Value {
        json!({"version": 1, "apis": [self.api], "ca_fingerprint": fingerprint(&self.e.ca),
            "organization": "acme", "issuer": self.issuer(), "client_id": "torngat-cli",
            "scopes": ["offline_access"], "redirect_host": "localhost", "redirect_ports": []})
    }

    fn file_command(&self, file: &Value, more: &[&str]) -> Command {
        std::fs::write(self.e.dir.path().join(FILE), file.to_string()).unwrap();
        let args = ["login", "--no-browser", "--file", FILE];
        self.bare_command(&[&args, more].concat())
    }

    /// Without the API's address and the CA's file in the environment.
    fn bare_command(&self, args: &[&str]) -> Command {
        let mut cmd = self.command("", args);
        for own in ["TORNGAT_API", "TORNGAT_PLATFORM_API", "TORNGAT_CA_FILE"] {
            cmd.env_remove(own);
        }
        cmd
    }

    fn default_ca(&self) -> PathBuf {
        self.path("../ca.pem")
    }

    /// A sign-in with `file` on a terminal where the person types `answer`, up to the address to
    /// sign in at or the command's end.
    fn answered(&self, file: &Value, answer: &str) -> Login {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let terminal = std::fs::File::options()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap();
        let master = std::fs::File::from(master);
        let mut typed = master.try_clone().unwrap();
        let mut cmd = self.file_command(file, &[]);
        cmd.stdin(terminal.try_clone().unwrap())
            .stdout(Stdio::piped())
            .stderr(terminal);
        let child = cmd.spawn().unwrap();
        // The command keeps the terminal's other side: only the child has it now.
        drop(cmd);
        let mut stderr = Box::new(BufReader::new(Terminal(master)));
        let mut said = Vec::new();
        while !said.ends_with(b"to go on:") {
            assert_ne!(stderr.read_until(b':', &mut said).unwrap(), 0);
        }
        writeln!(typed, "{answer}").unwrap();
        let mut said = String::from_utf8(said).unwrap();
        while !said.contains("\nhttps://") && stderr.read_line(&mut said).unwrap() != 0 {}
        Login {
            child,
            stderr,
            said,
        }
    }
}

/// A terminal's other side: reading it fails once the command has ended.
struct Terminal(std::fs::File);

impl std::io::Read for Terminal {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf).or(Ok(0))
    }
}

fn fingerprint(ca: &torngat_pki::Ca) -> String {
    let ca = torngat_pki::pem_certs(ca.cert_pem().as_bytes()).unwrap();
    torngat_pki::CaHash::of(&ca[0]).to_string()
}

/// The options that repeat what `file` names, so that nobody is asked.
fn repeats(file: &Value) -> Vec<&str> {
    let options = [
        ("--ca-fingerprint", "ca_fingerprint"),
        ("--issuer", "issuer"),
        ("--organization", "organization"),
    ];
    let options = options.map(|(option, field)| [option, file[field].as_str().unwrap()]);
    options.concat()
}

/// Free ports, held, from about `first`: below those that the system gives out by itself.
fn free_ports(first: u16) -> impl Iterator<Item = (u16, std::net::TcpListener)> {
    let first = first + u16::try_from(std::process::id() % 2_000).unwrap();
    let listen = |port| std::net::TcpListener::bind(("127.0.0.1", port)).ok();
    (first..).filter_map(move |port| listen(port).map(|held| (port, held)))
}

fn form_field(form: &str, name: &str) -> Option<String> {
    let mut fields = form.split('&').map(|f| f.split_once('=').unwrap());
    fields.find(|(n, _)| *n == name).map(|(_, v)| v.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_signs_in_in_a_browser() {
    let s = Signed::unsigned().await;
    std::fs::remove_dir(s.path("")).unwrap();
    let l = s.login(&["--scope", "offline_access"]);
    let base = format!("{}/authorize?a=b&response_type=code&", s.issuer());
    assert!(l.url().starts_with(&base), "{}", l.url());
    assert!(l.authority().starts_with("127.0.0.1:"));
    assert_eq!(l.asked("client_id"), "torngat-cli");
    assert_eq!(l.asked("scope"), "openid offline_access");
    assert_eq!(l.asked("code_challenge_method"), "S256");
    let token = s.signs_in(&l, &json!({"preferred_username": "ada@acme.test"}));
    let (state, challenge, redirect) = (
        l.asked("state"),
        l.asked("code_challenge"),
        l.asked("redirect_uri"),
    );
    assert_ne!(state, l.asked("nonce"));
    assert_eq!(state.len(), 43);

    let page = l.succeed();
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(!page.contains(&state) && !page.contains("secret"), "{page}");
    for header in ["no-store", "no-referrer", "default-src 'none'"] {
        assert!(page.contains(header), "{page}");
    }
    let o = l.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        o.stdout.contains(
            "signed in to acme as ada (your provider calls this person \"ada@acme.test\"), session"
        ),
        "{}",
        o.stdout
    );
    assert!(o.stderr.contains(&s.endpoint), "{}", o.stderr);

    let forms = std::mem::take(&mut s.state().forms);
    let [form] = &forms[..] else {
        panic!("{forms:?}")
    };
    let field = |name| form_field(form, name).unwrap();
    let verifier = field("code_verifier");
    let digest = sha2::Sha256::digest(&verifier);
    assert_eq!(URL_SAFE_NO_PAD.encode(digest), challenge);
    assert_eq!(field("grant_type"), "authorization_code");
    assert_eq!(
        field("code"),
        CODE.replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    );
    assert_eq!(
        field("redirect_uri")
            .replace("%3A", ":")
            .replace("%2F", "/"),
        redirect
    );
    assert_eq!(form_field(form, "client_secret"), None);

    let mode = std::fs::metadata(s.path("")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    let kept = s.kept();
    let mut whole = s.session(&session_token(1), ahead(0));
    whole["whose"]["issuer"] = json!(s.issuer());
    whole["refresh"]["scopes"] = json!(["openid", "offline_access"]);
    for time in ["until", "ends"] {
        whole[time] = kept[time].clone();
    }
    assert_eq!(kept, whole);
    assert_eq!(s.sent(), [(EXCHANGE.to_owned(), token, false)]);
    // The session is used as it is. The API's answer has its next end, not the last.
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let ends = kept["ends"].as_str().unwrap();
    let said = format!("the session acme is renewed until {ends}\n");
    assert!(o.stderr.contains(&said), "{}", o.stderr);
    assert_eq!((s.sent().len(), s.state().forms.len()), (1, 0));
}

/// The API makes a session only with the secret that the sign-in was begun with, which would make more of
/// a provider's token: it goes there alone, and nothing keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn the_secret_of_a_sign_in_is_not_in_the_file() {
    let s = Signed::unsigned().await;
    let mut before = String::new();
    for _ in 0..2 {
        let l = s.login(&[]);
        let nonce = l.asked("nonce");
        assert!(nonce.starts_with("torngatc1."), "{nonce}");
        s.signs_in(&l, &json!({}));
        let address = l.url().to_owned();
        l.succeed();
        let o = l.end();
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert!(o.stdout.contains(", then renewed until "), "{}", o.stdout);
        let secret = s.state().secrets.pop().unwrap();
        assert_eq!(secret.len(), 43);
        assert_ne!(secret, before);
        let file = std::fs::read_to_string(s.path("acme.json")).unwrap();
        let forms = s.state().forms.concat();
        for text in [&address, &o.stdout, &o.stderr, &file, &forms] {
            assert!(!text.contains(&secret), "{text}");
        }
        before = secret;
    }
}

/// Both names that providers register, and everything that is not the answer: refused, and waited
/// past, with a connection open that the browser never uses.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_answer_with_our_state_at_our_address_is_taken() {
    let s = Signed::unsigned().await;
    for name in ["127.0.0.1", "localhost"] {
        let l = s.login(&["--redirect-host", name]);
        let ours = l.authority();
        let port = ours.strip_prefix(&format!("{name}:")).unwrap();
        let _unused = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        let right = l.answer("code=1");
        for (host, target, status) in [
            (ours.as_str(), "/?code=1".to_owned(), "400"),
            (&ours, "/?code=1&state=other".to_owned(), "400"),
            (&ours, format!("{right}&state=other"), "400"),
            (&ours, format!("{right}&code=2"), "400"),
            (&ours, right.replacen('/', "/callback", 1), "404"),
            ("rebound.example", right.clone(), "400"),
            (&format!("rebound.example:{port}"), right.clone(), "400"),
            (name, right.clone(), "400"),
        ] {
            let page = l.switch_at("127.0.0.1", host, &target);
            let expected = format!("HTTP/1.1 {status}");
            assert!(page.starts_with(&expected), "{host} {target}: {page}");
        }
        assert_eq!(s.state().forms.len(), 0);
        s.signs_in(&l, &json!({}));
        // `localhost` may lead a browser to either address.
        let v6 = std::net::TcpListener::bind("[::1]:0").is_ok();
        let address = if name == "localhost" && v6 {
            "[::1]"
        } else {
            "127.0.0.1"
        };
        let page = l.switch_at(address, &ours, &right);
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        let o = l.end();
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(std::mem::take(&mut s.state().forms).len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_sign_in_keeps_nothing() {
    let s = Signed::unsigned().await;
    for (answer, why) in [
        (
            "error=access_denied&error_description=secret",
            "(access_denied)",
        ),
        ("error=secret&code=1", "(for a reason of its own)"),
        (
            "iss=https%3A%2F%2Fother.test&code=1",
            "not come from the identity provider asked",
        ),
        ("other=1", "without a code"),
    ] {
        let l = s.login(&[]);
        l.visit(&l.answer(answer));
        let o = l.end();
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains(why), "{}", o.stderr);
    }
    assert_eq!(s.state().forms.len(), 0);

    // The provider refuses the code.
    let l = s.login(&[]);
    s.renews_with(
        400,
        json!({"error": "invalid_grant", "error_description": "secret"}),
    );
    l.succeed();
    let o = l.end();
    assert!(o.stderr.contains("400 (invalid_grant)"), "{}", o.stderr);
    s.keeps_nothing();

    // The API refuses the token: its reason is shown as it is.
    let l = s.login(&[]);
    s.signs_in(&l, &json!({}));
    s.state().takes.clear();
    l.succeed();
    let o = l.end();
    assert_eq!(o.code, 1);
    assert!(
        o.stderr.contains("does not take it") && o.stderr.contains("401: too old"),
        "{}",
        o.stderr
    );
    assert!(!s.path("acme.json").exists());

    // A session that was there stays as it was.
    let session = s.session(&session_token(0), ahead(3600));
    s.keep(&session);
    let l = s.login(&[]);
    l.visit(&l.answer("error=access_denied"));
    assert_eq!(l.end().code, 1);
    let l = s.login(&[]);
    s.signs_in(&l, &json!({}));
    s.state().takes.clear();
    l.succeed();
    assert_eq!(l.end().code, 1);
    assert_eq!(s.kept(), session);
}

/// Somebody else on the machine who saw the address could finish the sign-in with their own account.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_not_replaced_by_another_person_s() {
    let s = Signed::unsigned().await;
    // Bob of the same provider; and the one that another provider calls ada too.
    let mut session = Value::Null;
    for (subject, issuer) in [("bob", s.issuer()), ("ada", "https://idp.test".to_owned())] {
        session = s.session(&session_token(0), ahead(3600));
        session["whose"]["issuer"] = json!(issuer);
        session["whose"]["subject"] = json!(subject);
        s.keep(&session);
        let l = s.login(&[]);
        s.signs_in(&l, &json!({}));
        l.succeed();
        let o = l.end();
        assert_eq!(o.code, 1, "{subject}");
        assert!(o.stderr.contains("of another person"), "{}", o.stderr);
        assert!(o.stderr.contains("--session acme logout"), "{}", o.stderr);
        assert_eq!(s.kept(), session);
        assert_eq!(s.sent(), []);
    }

    let l = s.login(&["--session", "mine"]);
    s.signs_in(&l, &json!({}));
    l.succeed();
    let o = l.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(s.path("mine.json").exists());
    assert_eq!(s.kept(), session);
}

/// A sign-in is the current session where there is a current one, and makes none current else. One whose
/// name is of the variable is that terminal's alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_is_the_current_session_only_where_there_is_one() {
    let s = Signed::unsigned().await;
    let signs_in = |name: &str, variable: bool| {
        let args = ["--no-browser", "--session", name];
        let mut cmd = s.login_command(if variable { &args[..1] } else { &args });
        if variable {
            cmd.env("TORNGAT_SESSION", name);
        }
        let l = s.begin(cmd);
        s.signs_in(&l, &json!({}));
        l.succeed();
        let o = l.end();
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert!(!o.stderr.contains("not the current"), "{}", o.stderr);
        o.stderr.contains("is the current session now")
    };
    // Without one, not even the lock is asked for.
    let lock = s.path("../current.lock");
    let held = std::fs::File::create(&lock).unwrap();
    held.lock().unwrap();
    assert!(!signs_in("acme", false));
    std::fs::remove_file(&lock).unwrap();
    assert!(!signs_in("acme", false));
    assert!(!lock.exists());
    assert_eq!(s.current(), None);
    assert_eq!(s.run(&["org", "switch", "acme"]).await.code, 0);
    let first = Some(json!(["acme", "acme"]));
    // Again the same: there is nothing to say.
    assert!(!signs_in("acme", false));
    assert_eq!(s.current(), first);
    assert!(!signs_in("mine", true));
    assert_eq!(s.current(), first);
    assert!(signs_in("mine", false));
    assert_eq!(s.current(), Some(json!(["mine", "acme"])));
}

/// A new sign-in in place of one's own session: that one is ended, also from a file that others could
/// open. The API may be busy first, and may fail to end it.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_sign_in_ends_the_session_it_replaces() {
    let s = Signed::unsigned().await;
    let mut session = s.session(&session_token(0), ahead(3600));
    session["whose"]["issuer"] = json!(s.issuer());
    for (n, mode, fails) in [(1, 0o600, false), (2, 0o644, false), (3, 0o600, true)] {
        s.keep(&session);
        std::fs::set_permissions(s.path("acme.json"), Permissions::from_mode(mode)).unwrap();
        s.state().ends_none = fails;
        s.state().not_yet = [(503, Some("1"))].into();
        s.state().forms.clear();
        let l = s.login(&[]);
        let id = s.signs_in(&l, &json!({}));
        l.succeed();
        let o = l.end();
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(o.stderr.contains("did not end"), fails, "{}", o.stderr);
        // What the API writes does not drive the terminal, nor look like a line of the client's.
        assert_eq!(o.stderr.contains("^[[2J signed out"), fails, "{}", o.stderr);
        assert!(!o.stderr.contains('\u{1b}'), "{}", o.stderr);
        assert_eq!(s.kept()["token"], session_token(n));
        let exchange = (EXCHANGE.to_owned(), id, false);
        let end = (END.to_owned(), session_token(0), false);
        assert_eq!(s.sent(), [exchange.clone(), exchange, end]);
        assert_eq!(s.state().forms.len(), 1);
    }
}

/// RFC 9207: a provider that says that it names itself in its answers must do so.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_without_the_issuer_is_refused_when_the_provider_always_gives_it() {
    let s = Signed::unsigned().await;
    let mut document = s.document();
    document["authorization_response_iss_parameter_supported"] = json!(true);
    s.serves("/.well-known/openid-configuration", document);
    let l = s.login(&[]);
    l.succeed();
    let o = l.end();
    assert_eq!(o.code, 1);
    let why = "not come from the identity provider asked";
    assert!(o.stderr.contains(why), "{}", o.stderr);
    assert_eq!(s.state().forms.len(), 0);

    let l = s.login(&[]);
    s.signs_in(&l, &json!({}));
    let issuer = s.issuer().replace(':', "%3A").replace('/', "%2F");
    l.visit(&l.answer(&format!("code=1&iss={issuer}")));
    let o = l.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_browser_comes_back_to_the_first_port_given_that_is_free() {
    let s = Signed::unsigned().await;
    let mut free = free_ports(26_000);
    let ((held, _socket), (other, socket)) = (free.next().unwrap(), free.next().unwrap());
    drop(socket);
    let (held, other) = (held.to_string(), other.to_string());
    let l = s.login(&["--redirect-port", &held, "--redirect-port", &other]);
    assert_eq!(l.authority(), format!("127.0.0.1:{other}"));
    s.signs_in(&l, &json!({}));
    l.succeed();
    let o = l.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
}

/// Each is signed by the provider or says that it is; none reaches the API.
#[tokio::test(flavor = "multi_thread")]
async fn an_id_token_that_is_not_of_this_sign_in_is_refused() {
    let s = Signed::unsigned().await;
    for changes in [
        json!({"nonce": "other"}),
        json!({"nonce": null}),
        json!({"iss": "https://other.test"}),
        json!({"aud": "other"}),
        json!({"exp": ahead(-600).unix_timestamp()}),
    ] {
        let l = s.login(&[]);
        s.signs_in(&l, &changes);
        l.succeed();
        let o = l.end();
        assert_eq!(o.code, 1, "{changes}");
        assert!(o.stderr.contains("ID token is refused"), "{}", o.stderr);
        s.keeps_nothing();
    }
    // Signed with a key that the provider does not list.
    let l = s.login(&[]);
    s.idp.rotate("k1");
    s.signs_in(&l, &json!({}));
    l.succeed();
    let o = l.end();
    assert!(o.stderr.contains("ID token is refused"), "{}", o.stderr);
    s.keeps_nothing();
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_refresh_token_the_session_ends_and_login_says_so() {
    let s = Signed::unsigned().await;
    // Asked for: nothing is said. Not given: what to ask for.
    for (options, given, note) in [
        (["--no-refresh"].as_slice(), true, None),
        (&[], false, Some("--scope offline_access")),
        (
            &["--scope", "offline_access"],
            false,
            Some("settings for this client"),
        ),
    ] {
        let l = s.login(options);
        let token = s.signs_in(&l, &json!({}));
        if !given {
            s.renews_with(200, json!({ "id_token": token }));
        }
        l.succeed();
        let o = l.end();
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(s.kept()["refresh"], Value::Null);
        match note {
            Some(note) => assert!(o.stderr.contains(note), "{}", o.stderr),
            None => assert!(!o.stderr.contains("note:"), "{}", o.stderr),
        }
    }
}

/// Both are kept with the session, and its renewal uses them.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_secret_and_an_authority_of_the_provider_are_used_and_kept() {
    let s = Signed::unsigned().await;
    let folder = s.e.dir.path();
    let ca = std::fs::read_to_string(folder.join("idp-ca.pem")).unwrap();
    std::fs::write(folder.join("own-ca.pem"), &ca).unwrap();
    write_private(
        &folder.join("client.txt"),
        format!("{CLIENT_SECRET}\n").as_bytes(),
    );
    // The system does not trust it any more.
    std::fs::write(folder.join("idp-ca.pem"), s.e.ca.cert_pem()).unwrap();
    let o = checked_output(output(s.login_command(&["--no-browser"])).await);
    assert!(o.stderr.contains("no trusted connection"), "{}", o.stderr);

    let l = s.login(&[
        "--issuer-ca-file",
        "own-ca.pem",
        "--client-secret-file",
        "client.txt",
    ]);
    s.signs_in(&l, &json!({}));
    l.succeed();
    let o = l.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
    let mut kept = s.kept();
    assert_eq!(kept["refresh"]["client_secret"], CLIENT_SECRET);
    assert_eq!(kept["refresh"]["issuer_ca"], ca);

    kept["until"] = json!(ahead(-1).format(&Rfc3339).unwrap());
    s.keep(&kept);
    let token = s.token("2", &s.issuer());
    s.state().takes.insert(token.clone(), ahead(3600));
    s.renews_with(200, json!({ "id_token": token }));
    let o = s.run(&["whoami"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let forms = s.state().forms.clone();
    assert_eq!(forms.len(), 2);
    for form in forms {
        let secret = form_field(&form, "client_secret");
        assert_eq!(secret.as_deref(), Some("client-secret%2B1%2F%3D"));
    }
}

/// Before the person is sent anywhere.
#[tokio::test(flavor = "multi_thread")]
async fn login_stops_at_a_document_or_a_session_that_is_not_ours() {
    let s = Signed::unsigned().await;
    let refused = async |why: &str| {
        let o = checked_output(output(s.login_command(&["--no-browser"])).await);
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains(why), "{}", o.stderr);
        assert!(!o.stderr.contains("Sign in to"), "{}", o.stderr);
    };
    let path = "/.well-known/openid-configuration";
    for (field, value, why) in [
        ("issuer", format!("{}/", s.issuer()), "another issuer"),
        (
            "authorization_endpoint",
            "http://a.test/".into(),
            "not an https://",
        ),
        ("token_endpoint", "http://a.test/".into(), "not an https://"),
        ("jwks_uri", "https://a@a.test/".into(), "not an https://"),
        (
            "authorization_endpoint",
            format!("{}/authorize#a", s.issuer()),
            "not an https://",
        ),
        (
            "token_endpoint",
            format!("{}#a", s.endpoint),
            "not an https://",
        ),
        (
            "jwks_uri",
            format!("{}/keys?\u{e9}", s.issuer()),
            "not an https://",
        ),
    ] {
        let mut document = s.document();
        document[field] = json!(value);
        s.serves(path, document);
        refused(why).await;
    }
    s.serves(path, s.document());

    let other = kept_ca(&torngat_pki::Ca::generate().unwrap());
    for (field, value, why) in [
        ("organization", "other", "of the organization other"),
        ("ca", &other, "of another cluster"),
    ] {
        let mut session = s.session(&session_token(0), ahead(3600));
        session[field] = json!(value);
        s.keep(&session);
        refused(why).await;
        assert_eq!(s.kept(), session);
    }
    std::fs::remove_file(s.path("acme.json")).unwrap();
    let mode = |mode| std::fs::set_permissions(s.path(""), Permissions::from_mode(mode)).unwrap();
    mode(0o755);
    refused("open to other users").await;
    mode(0o700);
    let mut cmd = s.login_command(&["--no-browser"]);
    cmd.env("TORNGAT_API", "https://127.0.0.1:1");
    let o = checked_output(output(cmd).await);
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("nobody was asked"), "{}", o.stderr);
    // One that cannot be read is replaced.
    s.keep(&json!("damaged"));
    let l = s.login(&[]);
    s.signs_in(&l, &json!({}));
    l.succeed();
    assert_eq!(l.end().code, 0);
    assert_eq!(s.kept()["token"], session_token(1));
}

/// The renewal's answer comes after the sign-in's: it must not take the new session's place.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_waits_for_a_renewal_and_replaces_it() {
    let s = Signed::unsigned().await;
    let mut session = s.session(&session_token(0), ahead(-5));
    session["whose"]["issuer"] = json!(s.issuer());
    s.keep(&session);
    let renewed = s.token("2", &s.issuer());
    s.state().takes.insert(renewed.clone(), ahead(3600));
    s.renews_with(
        200,
        json!({"id_token": renewed, "refresh_token": "refresh-secret-2"}),
    );
    s.state().hold = true;
    let sign_in = async {
        until(|| !s.state().forms.is_empty()).await;
        let mut l = s.login(&[]);
        s.signs_in(&l, &json!({}));
        l.succeed();
        while !has_lock(l.child.id()) && l.child.try_wait().unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        s.state().hold = false;
        l.end()
    };
    let (_, o) = tokio::join!(s.run(&["whoami"]), sign_in);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let kept = s.kept();
    assert_eq!(kept["token"], session_token(2));
    assert_eq!(kept["refresh"]["token"], REFRESH);
}

/// The address holds `&`, which a shell would take for its own.
#[tokio::test(flavor = "multi_thread")]
async fn the_browser_gets_the_address_as_one_argument() {
    let s = Signed::unsigned().await;
    let bin = s.e.dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let opened = s.e.dir.path().join("opened");
    let script = "#!/bin/sh\nprintf '%s %s' \"$#\" \"$1\" > \"$OPENED.new\"\n\
                  /bin/mv \"$OPENED.new\" \"$OPENED\"\n";
    std::fs::write(bin.join("xdg-open"), script).unwrap();
    std::fs::set_permissions(bin.join("xdg-open"), Permissions::from_mode(0o755)).unwrap();
    let mut cmd = s.login_command(&[]);
    cmd.env("PATH", &bin).env("OPENED", &opened);
    let l = s.begin(cmd);
    let done = tokio::time::timeout(Duration::from_secs(20), until(|| opened.exists())).await;
    assert!(done.is_ok(), "no browser was started");
    let got = std::fs::read_to_string(&opened).unwrap();
    assert_eq!(got, format!("1 {}", l.url()));
    s.signs_in(&l, &json!({}));
    l.succeed();
    assert_eq!(l.end().code, 0);
}

/// A request without a caller is a refusal, which counts against the machine's address.
#[tokio::test(flavor = "multi_thread")]
async fn the_api_is_only_connected_to_before_the_browser() {
    use tokio::io::AsyncReadExt as _;
    let s = Signed::unsigned().await;
    let config = testing::server_config(&s.e.api_tls.0, &s.e.api_tls.1);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("https://{}", listener.local_addr().unwrap());
    let seen = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut sent = Vec::new();
        // However the client closes it.
        let _ = tls.read_to_end(&mut sent).await;
        sent
    });
    let mut cmd = s.login_command(&["--no-browser"]);
    cmd.env("TORNGAT_API", api);
    let l = s.begin(cmd);
    assert_eq!(seen.await.unwrap(), b"");
    l.visit(&l.answer("error=access_denied"));
    assert_eq!(l.end().code, 1);
}

/// The operators' own organization, given or named by a login file: refused before anybody is asked
/// or sent to a browser, and nothing connects to the API of either side or to the provider.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_signs_in_to_the_platform_s_organization() {
    let s = Signed::unsigned().await;
    let listen = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let [api, platform_api, issuer] = [listen(), listen(), listen()];
    let at = |l: &std::net::TcpListener| format!("https://{}", l.local_addr().unwrap());
    let issuer_url = at(&issuer);
    let mut file = s.login_file();
    file["apis"] = json!([at(&api)]);
    file["organization"] = json!("system");
    file["issuer"] = json!(issuer_url);
    let options =
        format!("login --organization system --client-id torngat-cli --issuer {issuer_url}");
    let options: Vec<&str> = options.split(' ').collect();
    for mut cmd in [
        s.command(&at(&api), &options),
        s.file_command(&file, &[]),
        s.file_command(&file, &repeats(&file)),
        s.file_command(&file, &["--session", "ops"]),
    ] {
        cmd.env("TORNGAT_PLATFORM_API", at(&platform_api));
        let o = checked_output(output(cmd).await);
        assert_eq!(o.code, 1, "{}", o.stderr);
        assert!(
            o.stderr.contains("will be able to sign in later"),
            "{}",
            o.stderr
        );
        assert!(!o.stderr.contains("https://"), "{}", o.stderr);
        for l in [&api, &platform_api, &issuer] {
            l.set_nonblocking(true).unwrap();
            let called = l.accept().map(|_| ()).map_err(|e| e.kind());
            assert_eq!(called, Err(std::io::ErrorKind::WouldBlock));
        }
    }
    assert!(!s.path("system.json").exists() && !s.path("ops.json").exists());
}

/// What the file names is shown and asked before anything is contacted.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_file_is_confirmed_by_the_person() {
    let s = Signed::unsigned().await;
    // Where the file sends to: a connection made meanwhile waits here to be accepted.
    let listen = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (api, idp) = (listen(), listen());
    let address = |l: &std::net::TcpListener| format!("https://{}", l.local_addr().unwrap());
    let mut file = s.login_file();
    file["apis"] = json!([address(&api)]);
    file["issuer"] = json!(address(&idp));
    let o = s.answered(&file, "no").end();
    assert_eq!(o.code, 1);
    let said = o.stderr;
    for listener in [&api, &idp] {
        listener.set_nonblocking(true).unwrap();
        let none = listener.accept().unwrap_err();
        assert_eq!(none.kind(), std::io::ErrorKind::WouldBlock);
    }
    for shown in [
        "apis",
        "ca_fingerprint",
        "organization",
        "issuer",
        "client_id",
    ] {
        let value = &file[shown];
        let value = value[0].as_str().or(value.as_str()).unwrap();
        assert!(said.contains(&format!("  {value}\r\n")), "{shown}: {said}");
    }
    assert!(said.contains("gave you another way"), "{said}");
    assert!(said.contains("must be your own"), "{said}");
    assert!(said.contains("nothing was contacted"), "{said}");
    assert!(!said.contains("Sign in to"));

    // With a yes the same address is connected to.
    api.set_nonblocking(false).unwrap();
    let connected = std::thread::spawn(move || api.accept().is_ok());
    assert_eq!(s.answered(&file, "yes").end().code, 1);
    assert!(connected.join().unwrap());

    let l = s.answered(&s.login_file(), "yes");
    s.signs_in(&l, &json!({}));
    l.succeed();
    let o = l.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(s.kept()["ca"], kept_ca(&s.e.ca));
    assert!(!s.default_ca().exists());
}

/// Without a terminal: the person repeats the fingerprint, the issuer and the organization. After that the session
/// knows the API's address, and the same file is asked about no more.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_file_is_repeated_or_known_where_nobody_can_be_asked() {
    let s = Signed::unsigned().await;
    let file = s.login_file();
    let refused = async |file: &Value, more: &[&str], why: &str| {
        let o = checked_output(output(s.file_command(file, more)).await);
        assert_eq!(o.code, 1);
        assert!(o.stderr.contains(why), "{more:?}: {}", o.stderr);
        assert!(
            o.stderr.to_lowercase().contains("nothing was contacted"),
            "{}",
            o.stderr
        );
        assert!(!o.stderr.contains("Sign in to"), "{}", o.stderr);
    };
    let unasked = "without a terminal";
    refused(&file, &[], unasked).await;
    let all = repeats(&file);
    for left_out in [0, 2, 4] {
        let mut some = all.clone();
        some.drain(left_out..left_out + 2);
        refused(&file, &some, unasked).await;
    }
    // The person's own cluster and provider, recorded by somebody else in their organization.
    let mut forged = file.clone();
    forged["organization"] = json!("other");
    refused(&forged, &all[..4], unasked).await;
    refused(&forged, &all, "not what the login file says").await;
    let other = format!("sha256:{}", "0".repeat(64));
    for (option, value) in [
        ("--api", "https://127.0.0.1:1"),
        ("--organization", "other"),
        ("--client-id", "other"),
        ("--ca-fingerprint", &other),
        ("--issuer", "https://other.test"),
    ] {
        let mut more = all.clone();
        match more.iter().position(|o| *o == option) {
            Some(at) => more[at + 1] = value,
            None => more.extend([option, value]),
        }
        refused(&file, &more, "not what the login file says").await;
    }
    let mut cmd = s.file_command(&file, &all);
    cmd.env("TORNGAT_API", "https://127.0.0.1:1");
    let o = checked_output(output(cmd).await);
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("unset TORNGAT_API"), "{}", o.stderr);
    assert!(!s.default_ca().exists());

    let l = s.begin(s.file_command(&file, &all));
    assert!(l.authority().starts_with("localhost:"));
    assert_eq!(l.asked("scope"), "openid offline_access");
    s.signs_in(&l, &json!({}));
    l.succeed();
    let o = l.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(s.kept()["apis"], file["apis"]);
    let o = checked_output(output(s.bare_command(&["whoami"])).await);
    assert_eq!(o.code, 0, "{}", o.stderr);

    let l = s.begin(s.file_command(&file, &[]));
    l.visit(&l.answer("error=access_denied"));
    assert_eq!(l.end().code, 1);
    for (field, value, why) in [
        ("apis", json!([s.api, "https://other.test"]), unasked),
        ("organization", json!("other"), "of the organization acme"),
        (
            "issuer",
            json!("https://other.test"),
            "of another identity provider",
        ),
        ("client_id", json!("other"), unasked),
    ] {
        let mut changed = file.clone();
        changed[field] = value;
        refused(&changed, &["--session", "acme"], why).await;
    }
}

/// The certificate for the whole computer stays as it is, and is not used; one given must be the
/// file's; and the session of another cluster is not replaced by a person who only repeats what the
/// file says.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_file_cannot_replace_the_ca() {
    let s = Signed::unsigned().await;
    let other = torngat_pki::Ca::generate().unwrap();
    std::fs::write(s.default_ca(), other.cert_pem()).unwrap();
    let file = s.login_file();
    let all = repeats(&file);

    let mut cmd = s.file_command(&file, &all);
    cmd.env("TORNGAT_CA_FILE", s.default_ca());
    let o = checked_output(output(cmd).await);
    assert_eq!(o.code, 1);
    assert!(
        o.stderr.contains("not the one that the login file names"),
        "{}",
        o.stderr
    );
    s.keeps_nothing();

    let mut session = s.session(&session_token(0), ahead(3600));
    session["whose"]["issuer"] = json!(s.issuer());
    session["ca"] = json!(kept_ca(&other));
    s.keep(&session);
    let o = checked_output(output(s.file_command(&file, &all)).await);
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("of another cluster"), "{}", o.stderr);
    assert_eq!(s.kept(), session);

    let l = s.begin(s.file_command(&file, &[&all[..], &["--session", "two"]].concat()));
    s.signs_in(&l, &json!({}));
    l.succeed();
    let o = l.end();
    assert_eq!(o.code, 0, "{}", o.stderr);
    let held = std::fs::read_to_string(s.default_ca()).unwrap();
    assert_eq!(held, other.cert_pem());
}

/// A forged "new CA" must not get as far as its own provider's page: with or without the question.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_a_login_file_cannot_replace_ends_it_before_anything() {
    let s = Signed::unsigned().await;
    let session = s.session(&session_token(0), ahead(3600));
    s.keep(&session);
    let listen = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = |l: &std::net::TcpListener| format!("https://{}", l.local_addr().unwrap());
    let (api, idp) = (listen(), listen());
    let other = torngat_pki::Ca::generate().unwrap();
    let mut file = s.login_file();
    file["apis"] = json!([address(&api)]);
    file["ca_fingerprint"] = json!(fingerprint(&other));
    let (mut issuer, mut organization) = (file.clone(), file);
    issuer["issuer"] = json!(address(&idp));
    organization["issuer"] = session["whose"]["issuer"].clone();
    organization["organization"] = json!("other");
    for (file, why) in [
        (issuer, "of another identity provider"),
        (organization, "of the organization acme"),
    ] {
        for repeated in [&[][..], &repeats(&file)] {
            let args = [repeated, &["--session", "acme"]].concat();
            let o = checked_output(output(s.file_command(&file, &args)).await);
            assert_eq!(o.code, 1);
            assert!(o.stderr.contains(why), "{}", o.stderr);
            assert!(o.stderr.contains("Nothing was contacted"), "{}", o.stderr);
            assert_eq!(s.kept(), session);
        }
    }
    for listener in [api, idp] {
        listener.set_nonblocking(true).unwrap();
        let none = listener.accept().unwrap_err();
        assert_eq!(none.kind(), std::io::ErrorKind::WouldBlock);
    }
}

/// The cluster has a new CA: the person signs in with its new login file, and that is all. A session
/// of another person stays, as it does without a new CA.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_ca_takes_one_confirmed_sign_in() {
    let s = Signed::unsigned().await;
    let old = torngat_pki::Ca::generate().unwrap();
    for (subject, code) in [("bob", 1), ("ada", 0)] {
        let mut session = s.session(&session_token(0), ahead(3600));
        session["whose"]["subject"] = json!(subject);
        session["whose"]["issuer"] = json!(s.issuer());
        session["ca"] = json!(kept_ca(&old));
        session["apis"] = json!(["https://192.0.2.1:8443"]);
        s.keep(&session);
        let l = s.answered(&s.login_file(), "yes");
        let shown = l.said.contains("takes the place of the session acme");
        assert!(shown && l.said.contains(&fingerprint(&old)), "{}", l.said);
        assert!(l.said.contains("https://192.0.2.1:8443\r\n"), "{}", l.said);
        assert!(l.said.contains("stop and ask your operator"), "{}", l.said);
        s.signs_in(&l, &json!({}));
        l.succeed();
        let o = l.end();
        assert_eq!(o.code, code, "{subject}: {}", o.stderr);
        assert_eq!(s.kept() == session, code == 1, "{subject}");
    }
    assert_eq!(s.kept()["ca"], kept_ca(&s.e.ca));
    let o = checked_output(output(s.bare_command(&["whoami"])).await);
    assert_eq!(o.code, 0, "{}", o.stderr);
}

/// Each session has its own address and certificate: nothing is given for either.
#[tokio::test(flavor = "multi_thread")]
async fn sessions_of_two_clusters_are_used_side_by_side() {
    let s = Signed::unsigned().await;
    let other = Env::new().await;
    let asked = Arc::new(Mutex::new(State::default()));
    let api = serve_double(&other, api_double(asked.clone())).await;
    let mut second = s.login_file();
    second["apis"] = json!([api]);
    second["ca_fingerprint"] = json!(fingerprint(&other.ca));
    for (file, name) in [(s.login_file(), "one"), (second, "two")] {
        let l =
            s.begin(s.file_command(&file, &[&repeats(&file)[..], &["--session", name]].concat()));
        let token = s.signs_in(&l, &json!({}));
        asked.lock().unwrap().takes.insert(token, ahead(3600));
        l.succeed();
        let o = l.end();
        assert_eq!(o.code, 0, "{}", o.stderr);
    }
    let seen = || {
        (
            s.sent().len(),
            std::mem::take(&mut asked.lock().unwrap().api).len(),
        )
    };
    assert_eq!(seen(), (1, 1));
    for (name, reached) in [("one", (1, 0)), ("two", (0, 1)), ("one", (1, 0))] {
        let o = checked_output(output(s.bare_command(&["--session", name, "whoami"])).await);
        assert_eq!(o.code, 0, "{name}: {}", o.stderr);
        assert_eq!(seen(), reached, "{name}");
    }
}

/// What the API presents is another certificate than the file names.
#[tokio::test(flavor = "multi_thread")]
async fn a_ca_that_is_not_the_login_file_s_is_not_kept() {
    let s = Signed::unsigned().await;
    let mut file = s.login_file();
    file["ca_fingerprint"] = json!(format!("sha256:{}", "0".repeat(64)));
    let o = checked_output(output(s.file_command(&file, &repeats(&file))).await);
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("nothing was written"), "{}", o.stderr);
    assert!(!s.default_ca().exists());
    s.keeps_nothing();
}

/// `--scope` adds to the file's; the redirect options go before it.
#[tokio::test(flavor = "multi_thread")]
async fn options_add_to_a_login_file_or_go_before_it() {
    let s = Signed::unsigned().await;
    let mut free = free_ports(29_000);
    let ((of_file, a), (given, b)) = (free.next().unwrap(), free.next().unwrap());
    drop((a, b));
    let mut file = s.login_file();
    file["scopes"] = json!(["profile", "groups"]);
    file["redirect_ports"] = json!([of_file]);
    let all = repeats(&file);
    let port = given.to_string();
    let options = "--scope offline_access --scope profile --redirect-host 127.0.0.1";
    let options: Vec<_> = options
        .split(' ')
        .chain(["--redirect-port", &port])
        .collect();
    for (more, scopes, authority) in [
        (
            &[][..],
            "openid profile groups",
            format!("localhost:{of_file}"),
        ),
        (
            &options,
            "openid profile groups offline_access",
            format!("127.0.0.1:{given}"),
        ),
    ] {
        let l = s.begin(s.file_command(&file, &[&all, more].concat()));
        assert_eq!(l.asked("scope"), scopes);
        assert_eq!(l.authority(), authority);
        l.visit(&l.answer("error=access_denied"));
        assert_eq!(l.end().code, 1);
    }
}
