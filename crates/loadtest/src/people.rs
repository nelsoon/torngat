//! `people`: what the people and the service accounts of organizations do, as many at once and as often as
//! told, to see what their requests cost and where they are held back.
//!
//! - `sign-in`: people sign in at the test provider (`examples/people-provider.rs`). Their sessions are kept in
//!   a file for the other steps, or ended at once.
//! - `sign-out`: ends the sessions of a file.
//! - `work`: the same requests at a fixed rate, by callers in turn: people with those sessions, service
//!   accounts with their keys, an administrator, somebody who guesses sessions.
//! - `hold`: requests whose body comes slowly, all at once.
//!
//! Every rate, number and time has a bound, and `SIGINT` or `SIGTERM` ends a step early, with its report. The
//! exit code is not 0 when a call that was to be served was not. No session and no token is printed: the
//! file of the sessions alone has them, and its owner alone can read it.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{Args, Subcommand, value_parser};
use http::Method;
use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use torngat_agent::backoff::spread_seed;
use torngat_api::Name;
use torngat_api::session::PROGRAM_NONCE_PREFIX;
use torngat_pki::{Holder, SessionToken};
use zeroize::Zeroizing;

use crate::api::{Api, ApiError};
use crate::stats::{Phase, Stats};
use crate::{ApiArgs, Res};

/// The host that the test provider proves to be.
const PROVIDER: &str = "idp.test";
/// How long one sign-in may take, all tries included, and the longest wait between two tries but for its
/// random part: `LONG` and `MAX_BUSY_WAIT` of the client (`crates/cli/src/session.rs`).
const SIGN_IN_WITHIN: Duration = Duration::from_secs(30);
const MAX_BUSY_WAIT: Duration = Duration::from_secs(8);
/// A call that begins later than this after its moment is counted (`late`): less than half of the smallest
/// difference that is looked for, 5 ms, and more than a timer is off.
const LATE: Duration = Duration::from_millis(2);
/// How long after the end of a step at a rate its last calls may still begin.
const GRACE: Duration = Duration::from_millis(50);
/// Counts that make a step fail, besides `failures`: answers other than the expected ones, and calls never made.
const NOT_SERVED: &str = "not_served";
const NOT_SENT: &str = "not_sent";
/// Most sessions that one `sign-in` makes: more than an organization can have.
const MOST_SESSIONS: u64 = 10_000;

#[derive(Args)]
pub struct PeopleArgs {
    #[command(flatten)]
    api: ApiArgs,
    /// The name of the phase in the report.
    #[arg(long, default_value = "people")]
    name: String,
    /// Where the report goes (JSON lines), besides standard output.
    #[arg(long)]
    out: Option<PathBuf>,
    #[command(subcommand)]
    op: Op,
}

#[derive(Subcommand)]
enum Op {
    /// Sign in `p-<n>` for n in `from..from+people`, in each organization.
    SignIn(SignIn),
    /// End the sessions of a file: those that have not ended stay in it, and with the last one it goes.
    SignOut {
        #[arg(long)]
        sessions: PathBuf,
        #[arg(long, default_value_t = 4, value_parser = value_parser!(u32).range(1..=64))]
        in_flight: u32,
    },
    /// Send requests at a fixed rate.
    Work(Work),
    /// Hold requests whose body comes slowly.
    Hold(Hold),
}

#[derive(Args)]
struct SignIn {
    /// An organization that has the test provider; repeated.
    #[arg(long = "org", value_parser = name, required = true)]
    orgs: Vec<Name>,
    #[arg(long, value_parser = value_parser!(u32).range(1..=5000))]
    people: u32,
    #[arg(long, default_value_t = 0, value_parser = value_parser!(u32).range(..100_000))]
    from: u32,
    /// Sign-ins of each person.
    #[arg(long, default_value_t = 1, value_parser = value_parser!(u32).range(1..=5000))]
    each: u32,
    /// The sign-ins begin evenly over this many seconds.
    #[arg(long, default_value_t = 0, value_parser = value_parser!(u32).range(..=3600))]
    within_secs: u32,
    #[arg(long, default_value_t = 16, value_parser = value_parser!(u32).range(1..=256))]
    in_flight: u32,
    /// The test provider's address, as this machine reaches it (`host:port`).
    #[arg(long)]
    provider: String,
    /// Its authority (`ca.pem` of its directory).
    #[arg(long)]
    provider_ca: PathBuf,
    /// The client id that the organizations gave their provider.
    #[arg(long, value_parser = name)]
    client: Name,
    /// The new file that keeps the sessions (0600).
    #[arg(
        long,
        required_unless_present = "sign_out",
        conflicts_with = "sign_out"
    )]
    sessions: Option<PathBuf>,
    /// End each session as soon as it is made.
    #[arg(long)]
    sign_out: bool,
}

/// Who asks: all of these, in turn.
#[derive(Args)]
#[group(required = true, multiple = true)]
struct Callers {
    /// A file of `sign-in`: each of its sessions is a caller; repeated.
    #[arg(long)]
    sessions: Vec<PathBuf>,
    /// The organization of a service account and its key file, `ORG=FILE`; repeated.
    #[arg(long, value_name = "ORG=FILE", value_parser = org_and_file)]
    account_key: Vec<(Name, PathBuf)>,
    /// The administrator of `--key-file`, in this organization of the platform's.
    #[arg(long, value_name = "ORG", value_parser = name)]
    as_admin: Option<Name>,
    /// Somebody who sends another made-up session each time, to this organization.
    #[arg(long, value_name = "ORG", value_parser = name)]
    guess: Option<Name>,
}

/// What each caller asks, in this order. In a path, `{org}` is the caller's organization.
#[derive(Args)]
#[group(required = true, multiple = true)]
struct Requests {
    /// A path to read; repeated.
    #[arg(long, value_name = "PATH")]
    get: Vec<String>,
    /// Test instances only: the path of an instance whose user data is written over; repeated.
    #[arg(long, value_name = "PATH", value_parser = instance)]
    touch: Vec<String>,
    /// Test instances only: a path to delete, of something that is not there. Any answer but `404` and `409`
    /// is a failure; repeated.
    #[arg(long, value_name = "PATH")]
    delete: Vec<String>,
}

#[derive(Args)]
struct Work {
    #[command(flatten)]
    callers: Callers,
    #[command(flatten)]
    requests: Requests,
    /// How many numbers `{n}` in a path goes through, from 000000 on, as `api create` names instances.
    #[arg(long, default_value_t = 1, value_parser = value_parser!(u32).range(1..))]
    objects: u32,
    /// Read a list page after page: each request asks for the page after the last one read.
    #[arg(long)]
    pages: bool,
    /// Requests a second, of all callers together.
    #[arg(long, value_parser = value_parser!(u32).range(1..=5000))]
    rate: u32,
    #[arg(long, value_parser = value_parser!(u32).range(1..=3600))]
    secs: u32,
    /// Seconds at that rate before those, when connections are made: their times are not in the report.
    #[arg(long, default_value_t = 2, value_parser = value_parser!(u32).range(..=60))]
    warm_up_secs: u32,
    /// Requests in flight at most; with all of them taken, the rate is not held.
    #[arg(long, default_value_t = 64, value_parser = value_parser!(u32).range(1..=1024))]
    in_flight: u32,
}

#[derive(Args)]
struct Hold {
    #[command(flatten)]
    callers: Callers,
    /// The path asked with `POST`; `{org}` is the caller's organization.
    #[arg(long, value_name = "PATH", required_unless_present = "put")]
    post: Option<String>,
    /// The same with `PUT`: a part of an image.
    #[arg(long, value_name = "PATH", conflicts_with = "post")]
    put: Option<String>,
    /// Requests held at once.
    #[arg(long, value_parser = value_parser!(u32).range(1..=1024))]
    count: u32,
    /// Bytes of each body sent a second. No body is ever whole, so nothing is done.
    #[arg(long, default_value_t = 1024, value_parser = value_parser!(u32).range(1..=1 << 20))]
    bytes: u32,
    /// The server gives a body 30 s, but for an image's.
    #[arg(long, default_value_t = 25, value_parser = value_parser!(u32).range(1..=600))]
    secs: u32,
}

fn name(text: &str) -> Result<Name, String> {
    Name::new(text).map_err(|e| e.to_string())
}

fn org_and_file(text: &str) -> Result<(Name, PathBuf), String> {
    let (org, file) = text.split_once('=').ok_or("expected ORG=FILE")?;
    Ok((name(org)?, file.into()))
}

/// The path of one instance: never of something else that has a `spec` to change.
fn instance(path: &str) -> Result<String, String> {
    let parts: Vec<_> = path.split('/').collect();
    let is_name = |part: &&str| !part.is_empty() && !part.contains(['?', '#', '%', ':']);
    match parts[..] {
        [
            "",
            "v1",
            "orgs",
            org,
            "projects",
            project,
            "instances",
            name,
        ] if [org, project, name].iter().all(is_name) => Ok(path.to_owned()),
        _ => Err("expected /v1/orgs/ORG/projects/PROJECT/instances/INSTANCE".into()),
    }
}

/// What a step reports to, and whether it is to end.
#[derive(Clone)]
struct On {
    stats: Arc<Stats>,
    stop: Arc<watch::Sender<bool>>,
}

impl On {
    async fn stopped(&self) {
        let _ = self.stop.subscribe().wait_for(|stop| *stop).await;
    }
}

pub async fn people(args: PeopleArgs) -> Res<()> {
    let on = On {
        stats: Arc::default(),
        stop: stop_on_a_signal()?,
    };
    on.stats.rotate(&args.name);
    match args.op {
        Op::SignIn(a) => sign_in(&args.api, a, &on).await?,
        Op::SignOut {
            sessions,
            in_flight,
        } => sign_out(&args.api, &sessions, in_flight, &on).await?,
        Op::Work(a) => work(&args.api, a, &on).await?,
        Op::Hold(a) => hold(&args.api, a, &on).await?,
    }
    let phase = on.stats.rotate("");
    match &args.out {
        Some(out) => crate::report(&phase, out)?,
        None => println!("{}", phase.text()),
    }
    outcome(&phase)
}

/// The step's result: an error when something was not answered as expected, or was never sent.
fn outcome(phase: &Phase) -> Res<()> {
    let count = |what| phase.counts.get(what).copied().unwrap_or(0);
    let failed = crate::failures(phase) + count(NOT_SERVED);
    match (failed, count(NOT_SENT)) {
        (0, 0) => Ok(()),
        (_, 0) => Err(format!("{failed} failed").into()),
        (_, not_sent) => Err(format!(
            "{failed} failed, and {not_sent} were not sent: the rate was not reached, or the step was \
             ended early"
        )
        .into()),
    }
}

fn stop_on_a_signal() -> Res<Arc<watch::Sender<bool>>> {
    let stop = Arc::new(watch::Sender::new(false));
    for kind in [SignalKind::interrupt(), SignalKind::terminate()] {
        let (mut signal, stop) = (signal(kind)?, stop.clone());
        tokio::spawn(async move {
            signal.recv().await;
            stop.send_replace(true);
        });
    }
    Ok(stop)
}

/// When the calls of a step begin: `total` of them, evenly over the time `over` (zero: as fast as it goes), at
/// most `in_flight` at once.
struct Pace {
    total: u64,
    over: Duration,
    /// Those that are late are made after that time; without this they are given up.
    all: bool,
    in_flight: u32,
}

impl Pace {
    /// Runs `f` for each number from 0 on and the moment it is due, until a signal comes, and waits for all
    /// that began.
    async fn run<F, Fut>(self, on: &On, f: F)
    where
        F: Fn(u64, Instant) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let places = Arc::new(Semaphore::new(self.in_flight as usize));
        let mut begun = JoinSet::new();
        let start = Instant::now();
        for n in 0..self.total {
            let due = start + self.over.mul_f64(n as f64 / self.total as f64);
            let turn = async {
                sleep_until(due).await;
                places.clone().acquire_owned().await.ok()
            };
            let place = tokio::select! {
                biased;
                () = on.stopped() => None,
                place = turn => place,
            };
            let over = !self.all && start.elapsed() > self.over + GRACE;
            let Some(place) = place.filter(|_| !over) else {
                on.stats.add(NOT_SENT, self.total - n);
                break;
            };
            if !self.over.is_zero() && due.elapsed() > LATE {
                on.stats.count("late");
            }
            while begun.try_join_next().is_some() {}
            let one = f(n, due);
            begun.spawn(async move {
                one.await;
                drop(place);
            });
        }
        while begun.join_next().await.is_some() {}
    }
}

/// A new file that its owner alone can read.
fn new_file(file: &Path) -> Result<std::fs::File, String> {
    let mut new = std::fs::OpenOptions::new();
    let new = new.write(true).create_new(true).mode(0o600).open(file);
    new.map_err(|e| format!("{}: {e}", file.display()))
}

async fn sign_in(api: &ApiArgs, a: SignIn, on: &On) -> Res<()> {
    let orgs = a.orgs.len() as u64;
    let total = orgs * u64::from(a.people) * u64::from(a.each);
    if total > MOST_SESSIONS {
        return Err(format!("{total} sign-ins: {MOST_SESSIONS} at most").into());
    }
    let provider = Api::of_other(PROVIDER, &a.provider, &a.provider_ca, on.stats.clone())?;
    let api = api
        .client_without_admin(None, on.stats.clone())?
        .once_each();
    let kept = a.sessions.as_deref().map(new_file).transpose()?;
    let kept = kept.map(|file| Arc::new(Mutex::new(file)));
    let pace = Pace {
        total,
        over: Duration::from_secs(a.within_secs.into()),
        all: true,
        in_flight: a.in_flight,
    };
    pace.run(on, |n, due| {
        // One organization after the other, then the next person; all people before anybody's second time.
        let org = a.orgs[(n % orgs) as usize].clone();
        let person = u64::from(a.from) + n / orgs % u64::from(a.people);
        let person = format!("p-{person:05}");
        let (api, provider, client) = (api.clone(), provider.clone(), a.client.clone());
        let (kept, stats) = (kept.clone(), on.stats.clone());
        async move {
            let made = sign_in_one(&api, &provider, (&org, &client, &person), &stats).await;
            if made.is_ok() {
                stats.time("due.sign_in", due.elapsed());
            }
            let done = match (made, kept) {
                (Err(e), _) => Err(format!("sign-in: {e}")),
                (Ok(token), None) => end(&api, org.as_str(), &token).await,
                (Ok(token), Some(file)) => {
                    let line = Zeroizing::new(format!("{org} {}\n", *token));
                    let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
                    let written = file.write_all(line.as_bytes());
                    written.map_err(|e| format!("a session is not kept: {e}"))
                }
            };
            if let Err(e) = done {
                stats.fail(format!("{person} of {org}: {e}"));
            }
        }
    })
    .await;
    Ok(())
}

/// A session for `person`: a token of the provider for a new secret, exchanged for the session as the client
/// does it (`ask` in `crates/cli/src/session.rs`): again while the API is busy or fails, not after a lost
/// connection. Timed as `sign_in` from the token on, waits included.
async fn sign_in_one(
    api: &Api,
    provider: &Api,
    (org, client, person): (&Name, &Name, &str),
    stats: &Stats,
) -> Result<Zeroizing<String>, ApiError> {
    #[derive(Deserialize)]
    struct Minted {
        id_token: String,
    }
    #[derive(Deserialize)]
    struct Made {
        token: String,
    }
    /// `CreateSessionRequest::ProviderToken`, without a copy of the secret.
    #[derive(Serialize)]
    struct Grant<'a> {
        grant: &'a str,
        client: &'a str,
        secret: &'a str,
    }
    // Never with what the parser says: it can quote an answer, which has a token.
    let bad = |what: &str| ApiError(0, what.to_owned(), None);
    let mut secret = Zeroizing::new([0; 32]);
    let random = torngat_pki::tls::provider().secure_random;
    let filled = random.fill(&mut *secret);
    filled.map_err(|_| bad("no random number"))?;
    let secret = Zeroizing::new(URL_SAFE_NO_PAD.encode(*secret));
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(&*secret));
    let mint = format!("/mint?client={client}&sub={person}&nonce={PROGRAM_NONCE_PREFIX}{hash}");
    let minted = provider.call_with("mint", Method::GET, &mint, None).await?;
    let minted: Minted =
        serde_json::from_slice(&minted).map_err(|_| bad("the provider gave no token"))?;
    let id_token = Zeroizing::new(minted.id_token);
    let api = api.with_token(&id_token).map_err(|e| bad(&e))?;
    let grant = Grant {
        grant: "provider_token",
        client: "loadtest",
        secret: &secret,
    };
    // With room for all of it.
    let mut body = Zeroizing::new(Vec::with_capacity(256));
    serde_json::to_writer(&mut *body, &grant).map_err(|_| bad("the request"))?;
    let body = Bytes::from_owner(body);
    let path = format!("/v1/orgs/{org}/sessions");
    let started = Instant::now();
    let mut tries = 0;
    let made = loop {
        let made = api.call_with("exchange", Method::POST, &path, Some(body.clone()));
        let made = timeout_at(started + SIGN_IN_WITHIN, made).await;
        let e = match made.unwrap_or_else(|_| Err(bad("no answer in time"))) {
            Ok(made) => break made,
            Err(e) => e,
        };
        let wait = e.2.map(|after| {
            let after = after.max(Duration::from_secs(1));
            let wait = after.saturating_mul(1 << tries).min(MAX_BUSY_WAIT);
            wait + wait.mul_f64(spread_seed() as f64 / u64::MAX as f64)
        });
        let Some(wait) = wait.filter(|wait| started.elapsed() + *wait < SIGN_IN_WITHIN) else {
            return Err(e);
        };
        stats.count("sign_in.sent_again");
        sleep(wait).await;
        tries += 1;
    };
    stats.time("sign_in", started.elapsed());
    let made: Made = serde_json::from_slice(&made).map_err(|_| bad("the answer is no session"))?;
    Ok(Zeroizing::new(made.token))
}

/// Ends a session. One that lets nobody in any more has ended.
async fn end(api: &Api, org: &str, token: &str) -> Result<(), String> {
    let path = format!("/v1/orgs/{org}/sessions/current");
    let api = api.with_token(token)?;
    match api.call("sign_out", Method::DELETE, &path, None).await {
        Err(e) if e.0 != 401 => Err(format!("sign-out: {e}")),
        _ => Ok(()),
    }
}

/// A session and its organization.
type Session = (String, Zeroizing<String>);

fn sessions_of(file: &Path) -> Result<Vec<Session>, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let text = Zeroizing::new(text);
    let session = |line: &str| {
        let (org, token) = line.split_once(' ')?;
        Some((org.to_owned(), Zeroizing::new(token.to_owned())))
    };
    let sessions = text.lines().map(session).collect::<Option<_>>();
    sessions.ok_or_else(|| format!("{}: expected a file of `sign-in`", file.display()))
}

async fn sign_out(api: &ApiArgs, file: &Path, in_flight: u32, on: &On) -> Res<()> {
    let sessions = sessions_of(file)?.into_iter();
    let sessions: Arc<Vec<_>> = Arc::new(sessions.map(|s| (s, AtomicBool::new(false))).collect());
    let api = api.client_without_admin(None, on.stats.clone())?;
    let pace = Pace {
        total: sessions.len() as u64,
        over: Duration::ZERO,
        all: true,
        in_flight,
    };
    pace.run(on, |n, _| {
        let (api, sessions, stats) = (api.clone(), sessions.clone(), on.stats.clone());
        async move {
            let ((org, token), ended) = &sessions[n as usize];
            match end(&api, org, token).await {
                Ok(()) => ended.store(true, Ordering::Relaxed),
                Err(e) => stats.fail(format!("{org}: {e}")),
            }
        }
    })
    .await;
    if sessions
        .iter()
        .all(|(_, ended)| ended.load(Ordering::Relaxed))
    {
        return Ok(std::fs::remove_file(file)?);
    }
    // Without those that have ended: the next run would be refused for each, and after some of them the API
    // refuses all that comes from this address.
    let mut new = file.as_os_str().to_owned();
    new.push(".left");
    let new = PathBuf::from(new);
    // What a run that was killed left there.
    let _ = std::fs::remove_file(&new);
    let mut to = new_file(&new)?;
    for ((org, token), ended) in sessions.iter() {
        if !ended.load(Ordering::Relaxed) {
            to.write_all(Zeroizing::new(format!("{org} {}\n", **token)).as_bytes())?;
        }
    }
    Ok(std::fs::rename(&new, file)?)
}

#[derive(Clone)]
struct Caller {
    org: String,
    api: Api,
    guesses: bool,
}

impl Callers {
    fn all(&self, args: &ApiArgs, on: &On) -> Res<Vec<Caller>> {
        // Only `--as-admin` has the administrator's key: nobody else is ever taken for them.
        let plain = args.client_without_admin(None, on.stats.clone())?;
        let mut all = Vec::new();
        let mut add = |org: &str, api: Api, guesses| {
            all.push(Caller {
                org: org.to_owned(),
                api,
                guesses,
            });
        };
        for file in &self.sessions {
            for (org, token) in sessions_of(file)? {
                add(&org, plain.with_token(&token)?, false);
            }
        }
        for (org, key) in &self.account_key {
            add(
                org.as_str(),
                args.client_without_admin(Some(key), on.stats.clone())?,
                false,
            );
        }
        if let Some(org) = &self.as_admin {
            add(org.as_str(), args.client(None, on.stats.clone())?, false);
        }
        if let Some(org) = &self.guess {
            add(org.as_str(), plain.once_each(), true);
        }
        if all.is_empty() {
            return Err("the files given have no session".into());
        }
        Ok(all)
    }
}

/// One of the requests of [`Requests`].
#[derive(Clone)]
struct Asks {
    /// What it is timed as.
    what: &'static str,
    method: Method,
    path: String,
}

/// The page to ask for next of each list, by its path. `None`: only first pages are read.
type Pages = Option<Arc<Mutex<HashMap<String, String>>>>;

/// Who makes the `n`th request of a run, which one of theirs it is, and which time around: a caller makes all
/// of `requests`, then the next one does.
fn turn(n: u64, callers: usize, requests: usize) -> (usize, usize, u64) {
    let (callers, requests) = (callers as u64, requests as u64);
    let around = n / requests;
    ((around % callers) as usize, (n % requests) as usize, around)
}

async fn work(api: &ApiArgs, a: Work, on: &On) -> Res<()> {
    let callers = a.callers.all(api, on)?;
    let asks = |what, method: Method, paths: Vec<String>| {
        paths.into_iter().map(move |path| Asks {
            what,
            method: method.clone(),
            path,
        })
    };
    let requests: Vec<_> = asks("get", Method::GET, a.requests.get)
        .chain(asks("touch", Method::PATCH, a.requests.touch))
        .chain(asks("delete", Method::DELETE, a.requests.delete))
        .collect();
    let largest = Arc::new(AtomicU64::new(0));
    let pages: Pages = a.pages.then(Arc::default);
    let send = |n: u64, due: Instant| {
        let (caller, request, around) = turn(n, callers.len(), requests.len());
        let (caller, mut asks) = (callers[caller].clone(), requests[request].clone());
        let object = format!("{:06}", around % u64::from(a.objects));
        asks.path = asks.path.replace("{org}", &caller.org);
        asks.path = asks.path.replace("{n}", &object);
        let (largest, pages, stats) = (largest.clone(), pages.clone(), on.stats.clone());
        async move {
            if caller.guesses {
                guess(&caller.api, asks, &stats).await;
            } else {
                let size = ask(&caller.api, asks, (n, due), pages, &stats).await;
                largest.fetch_max(size, Ordering::Relaxed);
            }
        }
    };
    let warm_up = u64::from(a.rate) * u64::from(a.warm_up_secs);
    for (secs, before) in [(a.warm_up_secs, 0), (a.secs, warm_up)] {
        if before > 0 {
            forget_the_times(&on.stats);
        }
        let pace = Pace {
            total: u64::from(a.rate) * u64::from(secs),
            over: Duration::from_secs(secs.into()),
            all: false,
            in_flight: a.in_flight,
        };
        pace.run(on, |n, due| send(before + n, due)).await;
    }
    let largest = largest.load(Ordering::Relaxed);
    on.stats.add("largest_answer_bytes", largest);
    Ok(())
}

/// Begins the phase again after the warm-up, of which only what went wrong stays.
fn forget_the_times(stats: &Stats) {
    let warm_up = stats.rotate("");
    stats.rotate(&warm_up.name);
    for what in ["failures", NOT_SERVED, NOT_SENT] {
        if let Some(n) = warm_up.counts.get(what) {
            stats.add(what, *n);
        }
    }
}

/// The `n`th request of a run, timed as `due.<what>` from the moment it was due; the bytes of the answer, 0
/// without one.
async fn ask(api: &Api, asks: Asks, (n, due): (u64, Instant), pages: Pages, stats: &Stats) -> u64 {
    let Asks { what, method, path } = asks;
    // Of a running instance too, and never what it is already.
    let body = (method == Method::PATCH).then(|| {
        let spec = serde_json::json!({"user_data": format!("touched {n}")});
        serde_json::json!({ "spec": spec }).to_string().into_bytes()
    });
    let pages = pages.filter(|_| method == Method::GET);
    let locked = || {
        let pages = pages.as_ref()?;
        Some(pages.lock().unwrap_or_else(PoisonError::into_inner))
    };
    let page = locked().and_then(|pages| pages.get(&path).cloned());
    let asked = page.map(|token| {
        let sign = if path.contains('?') { '&' } else { '?' };
        format!("{path}{sign}page_token={token}")
    });
    let asked = asked.as_ref().unwrap_or(&path);
    let answer = api.call(what, method, asked, body).await;
    let is_expected = match &answer {
        Ok(_) => what != "delete",
        // Another change came before it, or there is nothing.
        Err(e) => matches!((what, e.0), ("touch" | "delete", 409) | ("delete", 404)),
    };
    if is_expected {
        stats.time(&format!("due.{what}"), due.elapsed());
    } else {
        stats.count(NOT_SERVED);
    }
    let Ok(answer) = answer else { return 0 };
    if let Some(mut pages) = locked() {
        match next_page(&answer) {
            Some(token) => pages.insert(path, token),
            None => pages.remove(&path),
        };
    }
    answer.len() as u64
}

fn next_page(answer: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Page {
        next_page_token: Option<String>,
    }
    serde_json::from_slice::<Page>(answer).ok()?.next_page_token
}

/// A request with a session that nobody has, which is to be refused.
async fn guess(api: &Api, asks: Asks, stats: &Stats) {
    let made_up = SessionToken::generate(Holder::person(uuid::Uuid::now_v7(), "nobody"));
    let api = match made_up.map(|session| api.with_token(&session.encode())) {
        Ok(Ok(api)) => api,
        _ => return stats.fail("no made-up session".into()),
    };
    match api.call("guess", asks.method, &asks.path, None).await {
        Ok(_) => stats.fail("a made-up session was let in".into()),
        Err(e) if matches!(e.0, 401 | 429) => {}
        // Not known whether it would have been let in.
        Err(_) => stats.count(NOT_SERVED),
    }
}

async fn hold(api: &ApiArgs, a: Hold, on: &On) -> Res<()> {
    let callers = a.callers.all(api, on)?;
    let (method, path) = match (a.post, a.put) {
        (Some(path), _) => (Method::POST, path),
        (None, path) => (Method::PUT, path.unwrap_or_default()),
    };
    let until = Instant::now() + Duration::from_secs(a.secs.into());
    let pace = Pace {
        total: a.count.into(),
        over: Duration::ZERO,
        all: true,
        in_flight: a.count,
    };
    pace.run(on, |n, _| {
        let caller = callers[n as usize % callers.len()].clone();
        let path = path.replace("{org}", &caller.org);
        let (method, on) = (method.clone(), on.clone());
        async move {
            match hold_one(&caller.api, (&method, &path), a.bytes, until, &on).await {
                Ok(None) => on.stats.count("hold.held"),
                Ok(Some(status)) => on.stats.count(&format!("hold.answered.{status}")),
                Err(e) => on.stats.fail(format!("a request was not held: {e}")),
            }
        }
    })
    .await;
    Ok(())
}

/// Sends a request and `bytes` of its body each second until `until`, never all of it; the status, if it is
/// answered before.
async fn hold_one(
    api: &Api,
    (method, path): (&Method, &str),
    bytes: u32,
    until: Instant,
    on: &On,
) -> Result<Option<String>, String> {
    let secs = until.saturating_duration_since(Instant::now()).as_secs();
    // More than is sent: a part at once, and one a second.
    let length = (secs + 3) * u64::from(bytes);
    let opened = api.open(method, path, length).await;
    let (mut tls, head) = opened.map_err(|e| e.to_string())?;
    let lost = |e: std::io::Error| e.to_string();
    tls.write_all(&head).await.map_err(lost)?;
    let part = vec![b' '; bytes as usize];
    let mut answer = [0; 64];
    while Instant::now() < until && !*on.stop.borrow() {
        let write = async {
            tls.write_all(&part).await?;
            tls.flush().await
        };
        // One that fails, or that is not taken, may have an answer to read.
        let sent = timeout(Duration::from_secs(1), write).await;
        match timeout(Duration::from_secs(1), tls.read(&mut answer)).await {
            Ok(Ok(n @ 1..)) => {
                let answer = String::from_utf8_lossy(&answer[..n]);
                let status = answer.split(' ').nth(1).unwrap_or("unknown");
                return Ok(Some(status.to_owned()));
            }
            Ok(Ok(_)) => return Err("closed without an answer".into()),
            Ok(Err(e)) => return Err(lost(e)),
            Err(_) => sent.unwrap_or(Ok(())).map_err(lost)?,
        }
    }
    Ok(None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
