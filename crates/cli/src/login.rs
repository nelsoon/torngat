//! `torngat login`: a person signs in at their identity provider in a browser, and the CLI keeps the
//! session ([`crate::session`]).
//!
//! The authorization code flow with PKCE (RFC 7636, `S256` alone) and a redirect to this machine's
//! loopback address (RFC 8252). The answer is taken once, with the `state` of this sign-in; the
//! code is of no use without the verifier, which stays in memory; and the ID token must carry the
//! `nonce` of this sign-in, so that one of another sign-in is not taken.
//!
//! The address to come back to has no path: Microsoft compares the path, and Google documents none.
//!
//! Stated limit: other users of this machine can see the address the browser is opened with, so
//! `state` and `nonce`. They could answer in the person's place and sign them in as somebody else.
//! `login` says who signed in, by the provider's words too, which many providers let people choose;
//! and it does not replace the session of another person.

use std::convert::Infallible;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Args;
use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, REFERRER_POLICY};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use torngat_api::Name;
use torngat_api::session::PROGRAM_NONCE_PREFIX;
use zeroize::Zeroizing;

use crate::Cli;
use crate::common::{ca_file, config_file, parse_name, print};
use crate::http::{Client, ClusterCa};
use crate::input::path_arg;
use crate::issuer::{Issuer, known_error};
use crate::login_file;
use crate::output::sanitize;
use crate::provider::read_ca;
use crate::session::{self, Account, AtProvider, Place, Refresh, Secret, SignedIn, Told};

mod passkey;

/// How long the person has to sign in.
const WAIT: Duration = Duration::from_secs(300);
/// How long one connection to the listener may take.
const CONNECTION: Duration = Duration::from_secs(10);
/// Longest request read by the listener.
const MAX_REQUEST: usize = 16 << 10;
/// Longest form: some times that of a code.
const MAX_FORM: usize = 8 << 10;
/// The most connections open on each address; the next ones wait.
const MAX_CONNECTIONS: usize = 16;
/// Longest client secret.
const MAX_SECRET: usize = 4 << 10;

/// Where the browser is sent back to: names of this machine alone.
#[derive(clap::ValueEnum, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RedirectHost {
    #[value(name = "127.0.0.1")]
    #[serde(rename = "127.0.0.1")]
    Address,
    Localhost,
}

#[derive(Args, Debug)]
pub(crate) struct LoginArgs {
    /// The login file your administrator gave you, in place of --organization, --issuer and
    /// --client-id. What it names is shown, and you are asked before anything is contacted
    #[arg(long, value_parser = path_arg())]
    file: Option<PathBuf>,
    /// The fingerprint of the cluster's CA, as your operator told you. Given with --file,
    /// --issuer and --organization, all as in the file: you are not asked
    #[arg(long, requires = "file")]
    pub ca_fingerprint: Option<String>,
    /// The organization to sign in to
    #[arg(long, value_parser = parse_name, required_unless_present = "file")]
    pub organization: Option<Name>,
    /// Sign in as the organization's super admin, with one of its passkeys, on the platform's sign-in
    /// page: for when nobody can sign in at an identity provider, or there is none yet
    #[arg(long, group = "passkey", requires_all = ["organization", "sign_in"], conflicts_with_all = [
        "file", "issuer", "client_id", "scopes", "no_refresh", "redirect_host", "issuer_ca_file",
        "client_secret_file",
    ])]
    super_admin: bool,
    /// Sign in as a local user of the organization, with your passkey, on the platform's sign-in page: for who
    /// has an account in the organization itself, and not at an identity provider
    #[arg(long, group = "passkey", requires_all = ["organization", "sign_in"], conflicts_with_all = [
        "file", "issuer", "client_id", "scopes", "no_refresh", "redirect_host", "issuer_ca_file",
        "client_secret_file",
    ])]
    user: bool,
    /// The address of the platform's sign-in page, as your operator told you
    #[arg(long, value_name = "URL", requires = "passkey", value_parser = passkey::page_at)]
    sign_in: Option<String>,
    /// The identity provider's address, exactly as the organization recorded it
    #[arg(long, required_unless_present_any = ["file", "super_admin", "user"])]
    pub issuer: Option<String>,
    /// The client id made at the provider for signing in to Torngat
    #[arg(long, required_unless_present_any = ["file", "super_admin", "user"])]
    pub client_id: Option<String>,
    /// Another scope to ask for besides `openid` and the login file's; again for more. Many providers let a session be
    /// renewed only with `offline_access`
    #[arg(long = "scope")]
    scopes: Vec<String>,
    /// Keep nothing to renew the session with: it ends with its token
    #[arg(long)]
    no_refresh: bool,
    /// Do not open a browser: only show the address to open
    #[arg(long)]
    no_browser: bool,
    /// The name of this machine in the redirect address registered at the provider. Default: the
    /// login file's, else 127.0.0.1
    #[arg(long, value_enum)]
    redirect_host: Option<RedirectHost>,
    /// The port of the redirect address, for a provider that wants it registered; again for more:
    /// the first that is free. Default: the login file's, else any free one
    #[arg(long, value_parser = clap::value_parser!(u16).range(1024..))]
    redirect_port: Vec<u16>,
    /// A file with one certificate (PEM), the only authority trusted for the provider, in place of
    /// the system's
    #[arg(long, value_parser = path_arg())]
    issuer_ca_file: Option<PathBuf>,
    /// A file with the client's secret, for a provider that wants one
    #[arg(long, value_parser = path_arg())]
    client_secret_file: Option<PathBuf>,
}

/// `torngat login`.
pub(crate) async fn login(cli: &Cli, a: &LoginArgs) -> Result<(), String> {
    if let Some(organization) = &a.organization {
        refuse_the_platform_s(organization)?;
        if let Some(sign_in) = &a.sign_in {
            let account = match a.user {
                true => Account::User,
                false => Account::SuperAdmin,
            };
            return passkey::login(cli, a, (organization, account), sign_in).await;
        }
    }
    let (file, cluster_ca, replaced) = match &a.file {
        Some(path) => {
            let (file, ca, replaced) = login_file::confirmed(cli, a, path).await?;
            (Some(file), ca, replaced)
        }
        None => (None, ClusterCa::read(&ca_file(cli))?, None),
    };
    let replaced = replaced.as_deref();
    let (organization, issuer_url, client_id, apis) = match (&file, a) {
        (Some(f), _) => (&f.organization, &f.issuer, &f.client_id, &f.apis),
        (
            None,
            LoginArgs {
                organization: Some(organization),
                issuer: Some(issuer),
                client_id: Some(client_id),
                ..
            },
        ) => (organization, issuer, client_id, &cli.api),
        _ => return Err("give --file, or --organization, --issuer and --client-id".into()),
    };
    let name = cli.session.as_ref().unwrap_or(organization);
    let place = Place::new(config_file("sessions")?, name.clone());
    // What can be refused is refused before the person is sent to a browser.
    let api = Client::anonymous(apis, None, cluster_ca)?;
    place.is_free_for(&api, organization, replaced)?;
    let there = api.is_there().await;
    there.map_err(|e| format!("the API cannot be used, so nobody was asked to sign in: {e}"))?;
    let secret = a.client_secret_file.as_deref().map(read_secret);
    let secret = secret.transpose()?;
    let ca = a.issuer_ca_file.as_deref();
    let ca = ca.map(|f| read_ca(f, "--issuer-ca-file")).transpose()?;
    // `--scope` adds to the file's scopes; the other options go before the file.
    let mut scopes = vec!["openid".to_owned()];
    let of_file = file.iter().flat_map(|f| &f.scopes);
    for scope in of_file.chain(&a.scopes) {
        if !scopes.contains(scope) {
            scopes.push(scope.clone());
        }
    }
    let mut ports = a.redirect_port.clone();
    let mut host = a.redirect_host;
    if let Some(file) = &file {
        if ports.is_empty() {
            ports.clone_from(&file.redirect_ports);
        }
        host = host.or(Some(file.redirect_host));
    }

    let issuer = Issuer::discover(issuer_url, client_id, ca.as_deref()).await?;
    let listener = Listener::bind(host.unwrap_or(RedirectHost::Address), &ports).await?;
    let (state, sign_in, verifier) = (random()?, random()?, random()?);
    // The API makes a session only for who has the secret of this: not for the token of a refresh alone.
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(sign_in.expose()));
    let nonce = Secret::new(format!("{PROGRAM_NONCE_PREFIX}{hash}"));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose()));
    let redirect = format!("http://{}", listener.authority);
    let url = issuer.sign_in_address(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", &redirect),
        ("scope", &scopes.join(" ")),
        ("state", state.expose()),
        ("nonce", nonce.expose()),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let text = format!(
        "Sign in to {organization} at {issuer_url}, in a browser on this machine:\n{url}\nThe \
         tokens are then asked of {}\n",
        issuer.token_endpoint()
    );
    eprint!("{}", sanitize(text.as_bytes()));
    a.show(&url);
    let expected = Expected {
        authority: listener.authority.clone(),
        state,
        issuer: issuer_url.clone(),
        always_named: issuer.names_itself(),
    };
    let code = listener.answer(expected, WAIT).await?;
    let tokens = issuer
        .redeem(&code, &verifier, &redirect, secret.as_ref(), &nonce)
        .await?;

    let refresh = tokens.refresh.filter(|_| !a.no_refresh);
    let given = refresh.is_some();
    let offline = scopes.iter().any(|s| s == "offline_access");
    let refresh = refresh.map(|token| Refresh {
        token,
        sent: false,
        token_endpoint: issuer.token_endpoint().to_owned(),
        scopes,
        client_secret: secret,
        issuer_ca: ca,
    });
    let new = SignedIn {
        organization: organization.clone(),
        provider: AtProvider {
            issuer: issuer_url.clone(),
            client_id: client_id.clone(),
            subject: tokens.subject,
        },
        refresh,
    };
    let by = (&tokens.id, &sign_in);
    let Told {
        subject,
        until,
        renewed,
    } = place.keep(&api, new, by, replaced).await?;
    let end = renewed.map(|end| format!(", then renewed until {end}"));
    let end = end.unwrap_or_default();
    let called = tokens
        .name
        .map(|n| format!(" (your provider calls this person {n:?})"));
    let called = called.unwrap_or_default();
    let text = format!(
        "signed in to {organization} as {subject}{called}, session {name}, until {until}{end}\n"
    );
    print(&sanitize(text.as_bytes()));
    if !given && !a.no_refresh {
        let ask = if offline {
            "Its settings for this client decide that"
        } else {
            "Many providers give it only when asked: sign in with --scope offline_access"
        };
        eprintln!(
            "note: the session ends at that time: the provider gave nothing to renew it with. {ask}"
        );
    }
    note_a_key_file(cli, name);
    session::follow(cli, &place).await;
    Ok(())
}

impl LoginArgs {
    /// Opens the address `url` for the person, unless they do that themselves.
    fn show(&self, url: &str) {
        if !self.no_browser && !open_browser(url) {
            eprintln!("No browser could be opened: open the address yourself.");
        }
    }
}

/// Says that the new session `name` is not what the next command takes, if it is not.
fn note_a_key_file(cli: &Cli, name: &Name) {
    if cli.key_file.is_some() {
        eprintln!("note: a key file is given, which is used first: give --session {name}");
    }
}

/// Refuses the platform's own organization, which the operators' API serves and has no sign-in yet
/// (#553 S3): the person's token would go to that API, for nothing.
pub(crate) fn refuse_the_platform_s(organization: &Name) -> Result<(), String> {
    if torngat_api::tenancy::is_on_operators_side(organization.as_str()) {
        return Err(format!(
            "the organization {organization} is the operators' own: people of the platform will be \
             able to sign in later, and until then an administrator's key is the way in. Nothing \
             was contacted"
        ));
    }
    Ok(())
}

/// The client's secret in `file`, without the line's end. An error never shows it.
fn read_secret(file: &Path) -> Result<Secret, String> {
    let bad = |why: &str| format!("the file given to --client-secret-file {why}");
    let text = std::fs::read(file).map(Zeroizing::new);
    let text = text.map_err(|e| bad(&format!("cannot be read: {e}")))?;
    let text = std::str::from_utf8(text.trim_ascii_end()).unwrap_or_default();
    if text.is_empty() || text.len() > MAX_SECRET || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad("does not hold a client secret alone, on one line"));
    }
    Ok(Secret::new(text.to_owned()))
}

/// 256 random bits as base64url: 43 characters, what RFC 7636 (4.1) advises for a verifier.
fn random() -> Result<Secret, String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    torngat_pki::tls::provider()
        .secure_random
        .fill(&mut *bytes)
        .map_err(|_| "this machine gives no random numbers")?;
    Ok(Secret::new(URL_SAFE_NO_PAD.encode(bytes.as_slice())))
}

/// Opens `url` (an `https://` one) in the person's browser, with no shell in between.
fn open_browser(url: &str) -> bool {
    let program = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    Command::new(program)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Ctrl-C ends this command, not the browser it started.
        .process_group(0)
        .spawn()
        .is_ok()
}

/// Waits on loopback for the browser to come back.
struct Listener {
    sockets: Vec<TcpListener>,
    /// The host and port the browser is sent to.
    authority: String,
}

impl Listener {
    /// On the first of `ports` that is free, or any without one.
    async fn bind(host: RedirectHost, ports: &[u16]) -> Result<Self, String> {
        // More than one try for any port: it must be free on both addresses.
        let ports = if ports.is_empty() { &[0; 5] } else { ports };
        for port in ports {
            let Ok(v4) = TcpListener::bind((Ipv4Addr::LOCALHOST, *port)).await else {
                continue;
            };
            let port = v4.local_addr().map_err(|e| e.to_string())?.port();
            let mut sockets = vec![v4];
            if host == RedirectHost::Address {
                let authority = format!("127.0.0.1:{port}");
                return Ok(Self { sockets, authority });
            }
            // A browser may take `localhost` for either address: another program that has the port
            // on the other one would get the answer.
            match TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await {
                Ok(v6) => sockets.push(v6),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
                // No IPv6 on this machine.
                Err(_) => {}
            }
            let authority = format!("localhost:{port}");
            return Ok(Self { sockets, authority });
        }
        Err("no port to wait for the browser on is free on this machine (--redirect-port)".into())
    }

    /// The code of the one answer that is `expected`, within `wait`. Everything else is refused and
    /// waited past.
    async fn answer(self, expected: Expected, wait: Duration) -> Answer {
        let mut listening = self.listen(Expects::Provider(expected));
        let answer = tokio::time::timeout(wait, listening.next()).await;
        // Nothing listens any more once there is an answer.
        listening.connections.shutdown().await;
        match answer {
            Ok(Some(answer)) => answer,
            _ => Err(format!(
                "nobody signed in within {} minutes: run it again. If the provider showed an \
                 error, check the client id and the redirect address registered there",
                wait.as_secs() / 60
            )),
        }
    }

    /// Takes the answers that are what it `expects`, until that is dropped. Connections are served side by
    /// side, as a browser opens some that it does not use.
    fn listen(self, expects: Expects) -> Listening {
        let (tx, answers) = mpsc::channel(1);
        let expects = Arc::new(expects);
        let mut connections = JoinSet::new();
        for socket in self.sockets {
            let (tx, expects) = (tx.clone(), expects.clone());
            connections.spawn(async move {
                let mut connections = JoinSet::new();
                loop {
                    // Each ends within `CONNECTION`.
                    while connections.len() >= MAX_CONNECTIONS {
                        connections.join_next().await;
                    }
                    match socket.accept().await {
                        Ok((tcp, _)) => {
                            connections.spawn(serve(tcp, expects.clone(), tx.clone()));
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                    while connections.try_join_next().is_some() {}
                }
            });
        }
        Listening {
            connections,
            answers,
        }
    }
}

/// A [`Listener`] that serves; its sockets are closed when it is dropped.
struct Listening {
    connections: JoinSet<()>,
    answers: mpsc::Receiver<Answer>,
}

impl Listening {
    async fn next(&mut self) -> Option<Answer> {
        self.answers.recv().await
    }
}

/// The code, or why there is none.
type Answer = Result<Secret, String>;

/// Serves one connection; its answer is passed on once the browser has its page.
async fn serve(tcp: TcpStream, expects: Arc<Expects>, tx: mpsc::Sender<Answer>) {
    let answer = Mutex::new(None);
    let service = service_fn(async |request| {
        let (status, found) = expects.read(request).await;
        if found.is_some() {
            *answer.lock().unwrap_or_else(PoisonError::into_inner) = found;
        }
        Ok::<_, Infallible>(page(status))
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(MAX_REQUEST)
        .serve_connection(TokioIo::new(tcp), service);
    // However the connection ended, an answer was read whole.
    let _ = tokio::time::timeout(CONNECTION, connection).await;
    let answer = answer.into_inner().unwrap_or_else(PoisonError::into_inner);
    if let Some(answer) = answer {
        let _ = tx.send(answer).await;
    }
}

/// A fixed page: nothing of the request is in it.
fn page(status: StatusCode) -> Response<Full<Bytes>> {
    let text = if status == StatusCode::OK {
        "<!doctype html><title>Torngat</title><p>Go back to the terminal: it says whether this worked."
    } else {
        "<!doctype html><title>Torngat</title><p>This is not the answer that torngat waits for."
    };
    let mut page = Response::new(Full::new(Bytes::from_static(text.as_bytes())));
    *page.status_mut() = status;
    for (name, value) in [
        (CONTENT_TYPE, "text/html; charset=utf-8"),
        (CACHE_CONTROL, "no-store"),
        (REFERRER_POLICY, "no-referrer"),
        (CONTENT_SECURITY_POLICY, "default-src 'none'"),
    ] {
        page.headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    page
}

/// What the browser is to bring.
enum Expects {
    Provider(Expected),
    /// The code for this command, in a form that the platform's sign-in page posts to `authority`.
    /// Nothing says who sent it: whether it holds is the API's to say, with this sign-in's secret.
    Code {
        authority: String,
    },
}

impl Expects {
    /// The status to answer `request` with, and what it says if it is an answer to take.
    async fn read(&self, request: Request<Incoming>) -> (StatusCode, Option<Answer>) {
        match self {
            Self::Provider(expected) => expected.read(&request),
            Self::Code { authority } => {
                if request.method() != Method::POST || request.uri().path() != "/" {
                    return (StatusCode::NOT_FOUND, None);
                }
                let refused = (StatusCode::BAD_REQUEST, None);
                if !is_sent_to(authority, &request) {
                    return refused;
                }
                let body = Limited::new(request.into_body(), MAX_FORM).collect().await;
                let body = body.map(|b| b.to_bytes()).unwrap_or_default();
                let form = std::str::from_utf8(&body).unwrap_or_default();
                match parameter(form, "code") {
                    Ok(Some(code)) if !code.expose().is_empty() => (StatusCode::OK, Some(Ok(code))),
                    _ => refused,
                }
            }
        }
    }
}

/// Whether `request` names this listener as `authority`, and nothing else: a page of a site whose name
/// leads here does not.
fn is_sent_to<B>(authority: &str, request: &Request<B>) -> bool {
    let mut hosts = request.headers().get_all(HOST).iter();
    hosts.next().is_some_and(|h| h == authority) && hosts.next().is_none()
}

/// What an identity provider's page must bring back.
struct Expected {
    authority: String,
    state: Secret,
    issuer: String,
    /// The issuer says that it names itself in each answer.
    always_named: bool,
}

impl Expected {
    /// The status to answer `request` with, and what it says if it is the answer waited for: sent to
    /// this address by its own name (so not by a page of a site whose name leads here), with the
    /// `state` of this sign-in.
    fn read<B>(&self, request: &Request<B>) -> (StatusCode, Option<Answer>) {
        if request.method() != Method::GET || request.uri().path() != "/" {
            return (StatusCode::NOT_FOUND, None);
        }
        let refused = (StatusCode::BAD_REQUEST, None);
        if !is_sent_to(&self.authority, request) {
            return refused;
        }
        let query = request.uri().query().unwrap_or_default();
        let fields = ["state", "code", "error", "iss"].map(|name| parameter(query, name));
        let [Ok(state), Ok(code), Ok(error), Ok(issuer)] = fields else {
            return refused;
        };
        if !state.is_some_and(|s| torngat_pki::digest_eq(s.expose(), self.state.expose())) {
            return refused;
        }
        // RFC 9207, 2.4: a provider that names itself must be the one asked, and one that says that
        // it always does must do it.
        let named = issuer.map_or(!self.always_named, |i| i.expose() == self.issuer);
        let answer = if !named {
            Err("the answer does not come from the identity provider asked: not taken".into())
        } else if let Some(error) = error {
            let error = known_error(error.expose());
            Err(format!(
                "the identity provider refused the sign-in ({error})"
            ))
        } else {
            code.ok_or_else(|| "the identity provider answered without a code".into())
        };
        (StatusCode::OK, Some(answer))
    }
}

/// The value of `name` in `query`, decoded; an error if it is there twice or cannot be read.
fn parameter(query: &str, name: &str) -> Result<Option<Secret>, ()> {
    let mut values = query
        .split('&')
        .filter_map(|pair| pair.split_once('=').filter(|(n, _)| *n == name));
    let Some((_, value)) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    decode(value).map(|v| Some(Secret::new(v))).ok_or(())
}

/// `value` without its percent-encoding (`+` is a space); `None` if it is not UTF-8 encoded so.
fn decode(value: &str) -> Option<String> {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'%' => {
                let digit = |b: u8| char::from(b).to_digit(16);
                let (high, low) = (digit(bytes.next()?)?, digit(bytes.next()?)?);
                u8::try_from(high * 16 + low).ok()?
            }
            b'+' => b' ',
            b => b,
        });
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_query_value_is_decoded_once_and_strictly() {
        let read = |query| parameter(query, "code").map(|v| v.map(|v| v.expose().to_owned()));
        assert_eq!(read("a=1&code=4%2F0A%2525+b"), Ok(Some("4/0A%25 b".into())));
        assert_eq!(read("xcode=1&codes=2&code"), Ok(None));
        for bad in [
            "code=1&code=1",
            "code=%2",
            "code=%zz",
            "code=%+1",
            "code=%ff",
        ] {
            assert_eq!(read(bad), Err(()), "{bad}");
        }
    }

    fn expected(listener: &Listener) -> Expected {
        Expected {
            authority: listener.authority.clone(),
            state: Secret::new("the-state".into()),
            issuer: "https://idp.test".into(),
            always_named: false,
        }
    }

    /// A connection left open does not make it wait longer, and nothing listens after it.
    #[tokio::test]
    async fn a_sign_in_that_nobody_ends_is_given_up() {
        assert_eq!(WAIT, Duration::from_secs(300));
        let listener = Listener::bind(RedirectHost::Address, &[]).await.unwrap();
        let at = listener.sockets[0].local_addr().unwrap();
        let _idle = TcpStream::connect(at).await.unwrap();
        let expected = expected(&listener);
        let answer = listener.answer(expected, Duration::from_millis(50)).await;
        assert!(answer.unwrap_err().contains("nobody signed in"));
        assert!(TcpStream::connect(at).await.is_err());
    }

    /// The one past the limit is served once another ends.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_listener_holds_a_bounded_number_of_connections() {
        use std::io::{Read as _, Write as _};
        let listener = Listener::bind(RedirectHost::Address, &[]).await.unwrap();
        let at = listener.sockets[0].local_addr().unwrap();
        let expected = expected(&listener);
        let connect = || std::net::TcpStream::connect(at).unwrap();
        let mut idle: Vec<_> = (0..MAX_CONNECTIONS).map(|_| connect()).collect();
        let answer = tokio::spawn(listener.answer(expected, WAIT));
        let mut next = connect();
        write!(next, "GET / HTTP/1.1\r\nHost: {at}\r\n\r\n").unwrap();
        next.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut page = String::new();
        assert!(next.read_to_string(&mut page).is_err());
        assert_eq!(page, "");
        idle.pop();
        next.set_read_timeout(Some(CONNECTION)).unwrap();
        next.read_to_string(&mut page).unwrap();
        assert!(page.starts_with("HTTP/1.1 400"), "{page}");
        answer.abort();
    }

    /// Another program that has the port on one of the two addresses of `localhost` would get the
    /// answer of a browser that goes there.
    #[tokio::test]
    async fn a_port_held_on_one_loopback_address_is_passed_over() {
        // Below the ports that the system gives out by itself.
        let first = 20_000 + u16::try_from(std::process::id() % 5_000).unwrap();
        let mut free = Vec::new();
        for port in first.. {
            let Ok(held) = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await else {
                // No IPv6 on this machine: nothing to hold.
                if port > first + 100 {
                    return;
                }
                continue;
            };
            if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.is_ok() {
                free.push((port, held));
            }
            if free.len() == 2 {
                break;
            }
        }
        let (other, _) = free.pop().unwrap();
        let (held, _socket) = free.pop().unwrap();
        let listener = Listener::bind(RedirectHost::Localhost, &[held, other]).await;
        assert_eq!(listener.unwrap().authority, format!("localhost:{other}"));
        let listener = Listener::bind(RedirectHost::Localhost, &[held]).await;
        assert!(listener.is_err_and(|e| e.contains("--redirect-port")));
    }

    /// What the source check of the API's TLS (`the_api_is_served_only_over_tls`) lets this file do
    /// holds here: plain HTTP on this machine's own addresses, for one answer.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_listener_is_on_loopback_alone_and_closes_after_its_one_answer() {
        use std::io::{Read as _, Write as _};
        for host in [RedirectHost::Address, RedirectHost::Localhost] {
            let listener = Listener::bind(host, &[]).await.unwrap();
            let sockets = listener.sockets.iter();
            let at: Vec<_> = sockets.map(|s| s.local_addr().unwrap()).collect();
            let port = at[0].port();
            let ours = [
                (Ipv4Addr::LOCALHOST, port).into(),
                (Ipv6Addr::LOCALHOST, port).into(),
            ];
            let most = if host == RedirectHost::Address { 1 } else { 2 };
            assert_eq!(at, ours[..at.len().min(most)]);

            let authority = listener.authority.clone();
            let expected = expected(&listener);
            let answer = tokio::spawn(listener.answer(expected, WAIT));
            let visit = |request: &str| {
                let mut tcp = std::net::TcpStream::connect(at[0]).unwrap();
                write!(tcp, "{request} HTTP/1.1\r\nHost: {authority}\r\n\r\n").unwrap();
                let mut page = String::new();
                tcp.read_to_string(&mut page).unwrap();
                assert!(!page.contains("the-"), "{page}");
                page[..12].to_owned()
            };
            for (request, status) in [
                ("POST /?state=the-state&code=the-code", "404"),
                ("HEAD /?state=the-state&code=the-code", "404"),
                ("GET /v1/version?state=the-state&code=the-code", "404"),
                ("GET /?state=the-other&code=the-code", "400"),
                ("GET /?state=the-state&code=the-code", "200"),
            ] {
                assert_eq!(visit(request), format!("HTTP/1.1 {status}"), "{request}");
            }
            assert_eq!(answer.await.unwrap().unwrap().expose(), "the-code");
            for at in at {
                assert!(std::net::TcpStream::connect(at).is_err(), "{at}");
            }
        }
    }

    #[test]
    fn a_random_value_is_a_verifier_and_never_the_same() {
        let (a, b) = (random().unwrap(), random().unwrap());
        assert!(a.expose().len() == 43 && a != b);
    }
}
