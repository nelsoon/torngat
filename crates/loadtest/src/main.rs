//! Load and reliability tool for the controller (test tooling: in no image and no release).
//!
//! It plays many nodes against a real `torngatd` controller, over the real control protocol and
//! mTLS, and checks what they are sent. `docs/TESTING.md` says how to run it.
//!
//! - `provision`: joins nodes for real (a join token each, made through the API; a P-256 file
//!   key each), and keeps their keys and certificates in a directory.
//! - `run`: plays those nodes ([`node`]) and checks every set they get ([`check`]). Signals mark
//!   what happens: `SIGUSR2` ends a phase (checked against the API, then reported), `SIGUSR1`
//!   makes every node reconnect at once, `SIGHUP` kills the controller (`--controller-pid`) and
//!   times how long until every node has a set again, `SIGINT` or `SIGTERM` ends the run.
//! - `api`: creates or changes instances through the API, timing each call.
//! - `people`: what the people and the service accounts of organizations do ([`people`]).
//! - `merge`: adds up the reports of several `run`s (one per load generator).

#![forbid(unsafe_code)]

#[cfg(test)]
mod agent_ended;
#[cfg(test)]
mod agent_holds;
#[cfg(test)]
mod agent_unlisted;
mod api;
mod check;
#[cfg(test)]
mod fake;
mod node;
mod people;
mod stats;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use http::Method;
use tokio::signal::unix::{SignalKind, signal};

use crate::api::{Api, needs_a_key, project_path};
use crate::check::{NodeView, Spread, without_new_set};
use crate::node::{FakeNode, Flap, FlapKind, Shared};
use crate::stats::{Phase, Stats};

type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Parser)]
#[command(about = "Fake nodes that load and check a real controller (test tooling)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// The API, verified against the cluster CA.
#[derive(Args, Clone)]
struct ApiArgs {
    /// An address of the customers' API (`host:port`, a controller's port 8443); repeated, each
    /// controller's. A call goes where the last was served; where it cannot connect or is
    /// redirected (that controller does not lead), it tries the next address (never the
    /// redirect's target), and is timed as `api.<call>.moved`, apart from the leader's own.
    /// The customers' API of a controller that does not lead answers `503` instead, and the
    /// next address is not tried: give the leader's address first.
    #[arg(long, required = true)]
    api: Vec<String>,
    /// An address of the operators' API (`host:port`, a controller's port 8444), as `--api`.
    #[arg(long, required = true)]
    platform_api: Vec<String>,
    /// The cluster CA certificate (`identity/ca.pem` of the controller).
    #[arg(long)]
    ca_file: PathBuf,
    /// The administrator's key file (`torngat admin-key new`; never printed).
    #[arg(long)]
    key_file: PathBuf,
}

impl ApiArgs {
    fn client(&self, project_key: Option<&Path>, stats: Arc<Stats>) -> Result<Api, String> {
        let given = (&self.api[..], &self.platform_api[..]);
        Api::new(given, &self.ca_file, &self.key_file, project_key, stats)
    }

    /// A client that never has the administrator's key: with the one in `account` at the customers' API, or
    /// with none.
    fn client_without_admin(
        &self,
        account: Option<&Path>,
        stats: Arc<Stats>,
    ) -> Result<Api, String> {
        let given = (&self.api[..], &self.platform_api[..]);
        Api::with_keys(given, &self.ca_file, (account, None), stats)
    }
}

/// Which nodes: `<prefix>-<n>` for n in `from..from+count`.
#[derive(Args, Clone)]
struct Nodes {
    #[arg(long)]
    prefix: String,
    #[arg(long, default_value_t = 0)]
    from: usize,
    #[arg(long)]
    count: usize,
    /// Where their keys and certificates are kept.
    #[arg(long)]
    dir: PathBuf,
}

impl Nodes {
    fn names(&self) -> impl Iterator<Item = String> + '_ {
        (self.from..self.from + self.count).map(|i| format!("{}-{i:05}", self.prefix))
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Join nodes for real: a join token each through the API, then the join protocol.
    Provision {
        #[command(flatten)]
        api: ApiArgs,
        #[command(flatten)]
        nodes: Nodes,
        /// The join endpoint (`host:port`).
        #[arg(long)]
        join: String,
        /// Joins at once (the join endpoint serves 16).
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
    },
    /// Play the nodes, check their sets, report per phase.
    Run(RunArgs),
    /// Create or change instances through the API.
    Api {
        #[command(flatten)]
        api: ApiArgs,
        /// `org/project`: one of the organization `system`, or a customer's with `--project-key-file`.
        #[arg(long)]
        project: String,
        /// The key file of a service account that has a role on the project, a customer's.
        #[arg(long)]
        project_key_file: Option<PathBuf>,
        #[arg(long, default_value_t = 32)]
        concurrency: usize,
        /// Where the timings go (JSON), besides standard output.
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(subcommand)]
        op: ApiOp,
    },
    /// Sign people in at a test provider, and send requests at a fixed rate as them, as service
    /// accounts, as an administrator or as somebody who guesses.
    People(people::PeopleArgs),
    /// Add up the phases of several reports (JSON lines), by phase name.
    Merge { files: Vec<PathBuf> },
}

#[derive(Subcommand, Clone)]
enum ApiOp {
    /// Create `<prefix><n>` for n in `from..from+count`, and a project of `system` first if there
    /// is none.
    Create {
        #[arg(long)]
        prefix: String,
        #[arg(long, default_value_t = 0)]
        from: usize,
        #[arg(long)]
        count: usize,
        #[arg(long, default_value_t = 65536)]
        memory_mib: u64,
    },
    /// Change the spec (user data set or cleared) of `count` instances spread over the project: a
    /// new generation each, to time how fast it reaches its node.
    Touch {
        #[arg(long)]
        count: usize,
    },
}

#[derive(Args)]
struct RunArgs {
    #[command(flatten)]
    nodes: Nodes,
    /// The control endpoint (`host:port`) each node dials first; then it follows the leader as
    /// the agent does, through the controller list its comparisons send.
    #[arg(long)]
    control: String,
    /// The API to check the sets against (without it, only the checks of each set alone);
    /// repeated, each controller's, as `api --api`.
    #[arg(long, requires_all = ["platform_api", "ca_file", "key_file", "project"])]
    api: Vec<String>,
    /// The operators' API, which gives the instances' nodes, as `api --platform-api`.
    #[arg(long, requires = "api")]
    platform_api: Vec<String>,
    #[arg(long)]
    ca_file: Option<PathBuf>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// `org/project` whose instances are checked: one of the organization `system`, or a customer's
    /// with `--project-key-file`.
    #[arg(long)]
    project: Option<String>,
    /// The key file of a service account that may read the project, a customer's.
    #[arg(long, requires = "project")]
    project_key_file: Option<PathBuf>,
    /// How long the sets may take to match the API at the end of a phase.
    #[arg(long, default_value_t = 60)]
    settle_secs: u64,
    /// Every phase after the first must find at least one instance in the API, or it fails;
    /// with this flag an empty project is accepted.
    #[arg(long)]
    allow_empty: bool,
    /// Memory each node registers: it fits `memory_mib / instance memory` instances.
    #[arg(long, default_value_t = 640 * 1024)]
    memory_mib: u64,
    /// Nodes are started evenly over this many seconds.
    #[arg(long, default_value_t = 30)]
    ramp_secs: u64,
    /// Where each phase's report goes (JSON lines), besides standard output.
    #[arg(long)]
    out: PathBuf,
    /// Read at each `SIGUSR2`: the name of the phase that starts.
    #[arg(long)]
    phase_file: PathBuf,
    /// The node (index among these) that changes its reports as fast as it can.
    #[arg(long)]
    flap_node: Option<usize>,
    #[arg(long, value_enum, default_value_t = FlapKind::Report)]
    flap_kind: FlapKind,
    #[arg(long, default_value_t = 1)]
    flap_concurrency: usize,
    /// The process id of the controller to kill (`SIGKILL`) at each `SIGHUP`: this exact process,
    /// never one found by name. It must run on this machine. A restarted controller has another
    /// id: use `--controller-pid-file` then.
    #[arg(long, value_parser = clap::value_parser!(i32).range(2..), conflicts_with = "controller_pid_file")]
    controller_pid: Option<i32>,
    /// A file holding the controller's process id (a supervisor writes it), read at each
    /// `SIGHUP`.
    #[arg(long)]
    controller_pid_file: Option<PathBuf>,
    /// The program name (`/proc/<pid>/comm`) the process must have to be killed: a process with
    /// another name (an id reused after a restart) is left alone and the step fails.
    #[arg(long, default_value = "torngatd")]
    controller_comm: String,
    /// How long after the kill every node may take to get a set again, or the run fails.
    #[arg(long, default_value_t = 120)]
    recover_secs: u64,
}

fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    match rt.block_on(main_async(Cli::parse())) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn main_async(cli: Cli) -> Res<()> {
    match cli.cmd {
        Cmd::Provision {
            api,
            nodes,
            join,
            concurrency,
        } => provision(api, nodes, join, concurrency).await,
        Cmd::Run(args) => run(args).await,
        Cmd::Api {
            api,
            project,
            project_key_file,
            concurrency,
            out,
            op,
        } => api_op(api, (project, project_key_file), concurrency, out, op).await,
        Cmd::People(args) => people::people(args).await,
        Cmd::Merge { files } => merge(&files),
    }
}

fn write_private(path: &Path, data: &[u8]) -> Res<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

/// Runs `f` on each item, `concurrency` at a time.
async fn each<T, F, Fut>(items: Vec<T>, concurrency: usize, f: F)
where
    T: Send + 'static,
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    let queue = Arc::new(Mutex::new(items.into_iter()));
    let f = Arc::new(f);
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..concurrency.max(1) {
        let (queue, f) = (queue.clone(), f.clone());
        workers.spawn(async move {
            loop {
                let next = queue.lock().unwrap_or_else(PoisonError::into_inner).next();
                match next {
                    Some(item) => f(item).await,
                    None => return,
                }
            }
        });
    }
    while workers.join_next().await.is_some() {}
}

async fn provision(args: ApiArgs, nodes: Nodes, join: String, concurrency: usize) -> Res<()> {
    let stats = Arc::new(Stats::default());
    stats.rotate("provision");
    let api = args.client(None, stats.clone())?;
    std::fs::create_dir_all(&nodes.dir)?;
    let dir = nodes.dir.clone();
    let todo: Vec<String> = nodes
        .names()
        .filter(|n| !dir.join(n).join("node.pem").exists())
        .collect();
    let started = Instant::now();
    let total = todo.len();
    let s = stats.clone();
    each(todo, concurrency, move |name| {
        let (api, dir, join, stats) = (api.clone(), dir.clone(), join.clone(), s.clone());
        async move {
            if let Err(e) = provision_one(&api, &dir, &join, &name, &stats).await {
                stats.fail(format!("{name}: {e}"));
            }
        }
    })
    .await;
    let phase = stats.rotate("");
    println!("{}", phase.text());
    println!(
        "{total} nodes joined in {:.1} s",
        started.elapsed().as_secs_f64()
    );
    if phase.failures.is_empty() {
        Ok(())
    } else {
        Err("some joins failed".into())
    }
}

/// One real join: a token for this node through the API, a new file key, the join protocol.
async fn provision_one(api: &Api, dir: &Path, join: &str, name: &str, stats: &Stats) -> Res<()> {
    let node = torngat_api::Name::new(name.to_owned())?;
    let body = serde_json::json!({"node": name, "ttl_seconds": 3600, "description": "load test"});
    let made = api
        .call(
            "join_token",
            Method::POST,
            "/v1/platform/joinTokens",
            Some(body.to_string().into_bytes()),
        )
        .await?;
    let made: serde_json::Value = serde_json::from_slice(&made)?;
    let token = zeroize::Zeroizing::new(
        made["token"]
            .as_str()
            .ok_or("the API gave no token")?
            .to_owned(),
    );
    let pem = torngat_pki::ca::node_key()?.serialize_pem();
    let key = torngat_agent::NodeKey::File(pem.clone().into_bytes());
    let started = Instant::now();
    let enrolled = torngat_agent::join::join(
        join,
        &token,
        &node,
        &key,
        false,
        torngat_agent::inventory::DiskProtection::NoMarker,
    )
    .await?;
    stats.time("join", started.elapsed());
    let d = dir.join(name);
    std::fs::create_dir_all(&d)?;
    write_private(&d.join("node.key"), pem.as_bytes())?;
    write_private(&d.join("node.pem"), enrolled.cert_chain_pem.as_bytes())?;
    let ca = dir.join("ca.pem");
    if !ca.exists() {
        write_private(&ca, enrolled.ca_pem.as_bytes())?;
    }
    Ok(())
}

/// When the first certificate in `pem` expires.
fn not_after(pem: &[u8]) -> Option<time::OffsetDateTime> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let der = CertificateDer::pem_slice_iter(pem).next()?.ok()?;
    torngat_pki::Validity::of(&der).ok().map(|v| v.not_after)
}

async fn run(args: RunArgs) -> Res<()> {
    let project_key = args.project_key_file.as_deref();
    if let Some(project) = &args.project {
        needs_a_key(project, project_key)?;
    }
    let stats = Arc::new(Stats::default());
    stats.rotate("start");
    let api = match (&args.api[..], &args.ca_file, &args.key_file) {
        ([_, ..], Some(c), Some(t)) => {
            let given = (&args.api[..], &args.platform_api[..]);
            Some(Api::new(given, c, t, project_key, stats.clone())?)
        }
        _ => None,
    };
    let ca_pem = std::fs::read(args.nodes.dir.join("ca.pem"))?;
    let (reconnect_tx, reconnect) = tokio::sync::watch::channel(0u64);
    let shared = Shared {
        stats: stats.clone(),
        reconnect,
        since: time::OffsetDateTime::now_utc(),
    };
    let mut views = Vec::new();
    let mut fleet = Vec::new();
    for (i, name) in args.nodes.names().enumerate() {
        let d = args.nodes.dir.join(&name);
        let cert_pem = std::fs::read(d.join("node.pem"))?;
        let key = std::fs::read(d.join("node.key"))?;
        let cfg = torngat_agent::AgentConfig {
            controller_url: format!("https://{}", args.control),
            controller_name: torngat_pki::CONTROLLER_NAME.into(),
            ca_pem: ca_pem.clone(),
            cert_pem: cert_pem.clone(),
            key: torngat_agent::NodeKey::File(key),
            cert_path: None,
            reconnect: torngat_agent::backoff::Policy::AGENT,
            member: None,
            follow: None,
        };
        let view = Arc::new(Mutex::new(NodeView::default()));
        views.push((name.clone(), view.clone()));
        fleet.push(FakeNode {
            name,
            connector: torngat_agent::Connector::new(&cfg)?,
            policy: cfg.reconnect,
            status: node::status(args.memory_mib, not_after(&cert_pem)),
            view,
            shared: shared.clone(),
            flap: (args.flap_node == Some(i)).then_some(Flap {
                kind: args.flap_kind,
                concurrency: args.flap_concurrency,
            }),
            loopback: false,
        });
    }
    // A node that registers has no role: each gets `compute` through the API once it exists.
    if let Some(api) = api.clone() {
        let (names, stats) = (
            fleet.iter().map(|f| f.name.clone()).collect::<Vec<_>>(),
            stats.clone(),
        );
        tokio::spawn(async move {
            for name in names {
                if let Err(e) = api.give_compute(&name, Duration::from_secs(120)).await {
                    stats.fail(format!("{name}: compute role: {e}"));
                }
            }
        });
    }
    if api.is_none() {
        tracing::warn!(
            "no --api, --ca-file and --key-file: the fake nodes have no role, nothing will be placed on them"
        );
    }
    let n = fleet.len().max(1) as u32;
    let step = Duration::from_secs(args.ramp_secs) / n;
    let started = Instant::now();
    tokio::spawn(async move {
        for f in fleet {
            tokio::spawn(f.run());
            tokio::time::sleep(step).await;
        }
    });
    // Every node got a set: the fleet is up.
    let up_views = views.clone();
    let up_stats = stats.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let all = up_views
                .iter()
                .all(|(_, v)| v.lock().unwrap_or_else(PoisonError::into_inner).has_set);
            if all {
                up_stats.time("fleet.all_first_set", started.elapsed());
                return;
            }
        }
    });

    let mut usr1 = signal(SignalKind::user_defined1())?;
    let mut usr2 = signal(SignalKind::user_defined2())?;
    let mut hup = signal(SignalKind::hangup())?;
    let killing = Arc::new(AtomicBool::new(false));
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    // Each phase is checked against the API once it has ended, in a task of its own, so that
    // signals keep being handled meanwhile; it is reported once checked.
    let mut checks = tokio::task::JoinSet::new();
    let first = std::cell::Cell::new(true);
    let end_phase = |next: &str, checks: &mut tokio::task::JoinSet<u64>| {
        let expect = !args.allow_empty && !first.replace(false);
        let ended = stats.rotate(next);
        let (api, views, out) = (api.clone(), views.clone(), args.out.clone());
        let project = args.project.clone().unwrap_or_default();
        let settle = Duration::from_secs(args.settle_secs);
        checks.spawn(async move {
            let mut ended = ended;
            if let Some(api) = api {
                let found = Stats::default();
                settle_check(&api, &project, &views, &found, settle, expect).await;
                let mut found = found.rotate("");
                (found.start, found.secs) = (ended.start, 0.0);
                ended.merge(&found);
            }
            failures(&ended) + u64::from(!reported(&ended, &out))
        });
    };
    loop {
        tokio::select! {
            _ = usr1.recv() => {
                stats.count("signal.reconnect_all");
                reconnect_tx.send_modify(|g| *g += 1);
            }
            _ = hup.recv() => {
                let target = match (args.controller_pid, &args.controller_pid_file) {
                    (Some(pid), _) => Some(Target::Pid(pid)),
                    (None, Some(f)) => Some(Target::File(f.clone())),
                    (None, None) => None,
                };
                match target {
                    None => stats.fail(
                        "SIGHUP: no --controller-pid or --controller-pid-file to kill".into(),
                    ),
                    Some(target) => {
                        if let Some(release) = claim_kill(&killing, &stats) {
                            let (views, stats, comm) =
                                (views.clone(), stats.clone(), args.controller_comm.clone());
                            let within = Duration::from_secs(args.recover_secs);
                            tokio::spawn(async move {
                                // Held until the task ends, however it ends.
                                let _release = release;
                                kill_controller(&target, &comm, views, stats, within).await;
                            });
                        }
                    }
                }
            }
            _ = usr2.recv() => {
                let next = std::fs::read_to_string(&args.phase_file).unwrap_or_default();
                end_phase(next.trim(), &mut checks);
            }
            _ = term.recv() => break,
            _ = int.recv() => break,
        }
    }
    end_phase("", &mut checks);
    let mut failed = 0;
    while let Some(n) = checks.join_next().await {
        failed += n?;
    }
    // What each node holds at the end.
    let held = views
        .iter()
        .map(|(_, v)| {
            v.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .current
                .len()
        })
        .collect();
    if let Some(spread) = Spread::of(held) {
        println!("{}", spread.text());
    }
    // Nodes ran on through the last wait: what they recorded since is a phase of its own.
    finish(failed, stats.rotate("after the last phase"), &args.out)
}

/// Where the controller's process id comes from.
#[derive(Debug, Clone)]
enum Target {
    Pid(i32),
    /// Read at each kill.
    File(PathBuf),
}

impl Target {
    /// The process id, 2 or more (never 0, 1 or a negative number, which `kill` takes for
    /// groups or every process).
    fn pid(&self) -> Res<i32> {
        match self {
            Target::Pid(p) => Ok(*p),
            Target::File(f) => std::fs::read_to_string(f)
                .map_err(|e| format!("cannot read {}: {e}", f.display()))?
                .trim()
                .parse::<i32>()
                .ok()
                .filter(|p| *p >= 2)
                .ok_or_else(|| format!("{} holds no process id of 2 or more", f.display()).into()),
        }
    }
}

/// Frees the right to start a kill when dropped (also when the task holding it panics).
struct KillRelease(Arc<AtomicBool>);

impl Drop for KillRelease {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// One kill and its recovery at a time: the right to start one, or `None` (counted as
/// `controller.kill_ignored` and logged) while the last is still being timed.
fn claim_kill(killing: &Arc<AtomicBool>, stats: &Stats) -> Option<KillRelease> {
    if killing.swap(true, Ordering::SeqCst) {
        stats.count("controller.kill_ignored");
        tracing::warn!("SIGHUP ignored: the last kill is still being timed");
        None
    } else {
        Some(KillRelease(killing.clone()))
    }
}

/// Whether process `pid` is alive and its name (`/proc/<pid>/comm`) is `comm`, which the kernel
/// keeps to 15 bytes. A zombie (dead, not yet reaped by its parent) is not alive: killing it does
/// nothing, so it is refused rather than reported as killed.
fn has_comm(pid: i32, comm: &str) -> Res<()> {
    let found = std::fs::read(format!("/proc/{pid}/comm"))
        .map_err(|e| format!("process {pid}: cannot read its name: {e}"))?;
    let found = found.strip_suffix(b"\n").unwrap_or(&found);
    let want = &comm.as_bytes()[..comm.len().min(15)];
    if found != want {
        return Err(format!(
            "process {pid} is not {comm:?}: it is {:?}",
            String::from_utf8_lossy(found)
        )
        .into());
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|e| format!("process {pid}: cannot read its state: {e}"))?;
    // `pid (comm) S ...`: the name may hold parentheses, so the state follows the last one.
    let state = stat
        .rsplit_once(") ")
        .and_then(|(_, rest)| rest.chars().next());
    if state == Some('Z') {
        return Err(format!("process {pid} is a zombie: it is already dead").into());
    }
    Ok(())
}

/// Kills the controller process of `target` (`SIGKILL`, by its id alone, and only if its name is
/// `comm`), then records how long until every node has a set from a session that started after
/// the kill (`controller.recovery`), or a failure if some have not after `within`. The
/// controller's own restart (`torngatd run --controller-child` starts its program again) is the
/// system under test, not this tool's work. A session that started before the kill is not
/// counted, as it may have been the dying controller's; one that started after it returned could
/// only be served by a process that was already going down (a window of milliseconds).
async fn kill_controller(
    target: &Target,
    comm: &str,
    views: Vec<(String, Arc<Mutex<NodeView>>)>,
    stats: Arc<Stats>,
    within: Duration,
) {
    let pid = match target.pid().and_then(|p| has_comm(p, comm).map(|()| p)) {
        Ok(p) => p,
        Err(e) => {
            stats.fail(format!("controller not killed: {e}"));
            return;
        }
    };
    let killed = tokio::process::Command::new("kill")
        .args(["-KILL", "--", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .status()
        .await;
    if !killed.as_ref().is_ok_and(|s| s.success()) {
        stats.fail(format!("controller {pid} not killed: {killed:?}"));
        return;
    }
    let at = Instant::now();
    stats.count("controller.killed");
    loop {
        let waiting = without_new_set(&views, at);
        if waiting == 0 {
            stats.time("controller.recovery", at.elapsed());
            return;
        }
        if at.elapsed() > within {
            stats.add("controller.not_recovered_nodes", waiting as u64);
            stats.fail(format!(
                "{waiting} nodes have no set {within:?} after the controller was killed"
            ));
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Reports a phase; false if the report could not be written (the run then fails).
fn reported(phase: &Phase, out: &Path) -> bool {
    report(phase, out)
        .inspect_err(|e| eprintln!("error: cannot write the report: {e}"))
        .is_ok()
}

/// The run's result, given the failures of the checked phases and the stats recorded since the
/// last one ended, which are reported when they hold failures.
fn finish(checked: u64, rest: Phase, out: &Path) -> Res<()> {
    let mut failed = checked + failures(&rest);
    if failures(&rest) > 0 && !reported(&rest, out) {
        failed += 1;
    }
    verdict(failed)
}

/// How many check failures a phase recorded.
fn failures(phase: &Phase) -> u64 {
    phase.counts.get("failures").copied().unwrap_or(0)
}

/// The run's result: an error when any phase recorded a check failure.
fn verdict(failed: u64) -> Res<()> {
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} check failures").into())
    }
}

/// What is wrong at the end of the settle time (nothing if the list is empty): instances the
/// scheduler has not placed, a project the phase expects to hold instances but whose list is
/// empty, and the nodes whose set differs from the API's.
fn unsettled_failures(
    listed: usize,
    unplaced: u64,
    expect: bool,
    differ: &[String],
    settle: Duration,
) -> Vec<String> {
    let mut out = Vec::new();
    if unplaced > 0 {
        out.push(format!(
            "unplaced after {settle:?}: {unplaced} instances still have no node"
        ));
    }
    if expect && listed == 0 {
        out.push("no instances: the API lists none, but the phase expects some".into());
    }
    out.extend(
        differ
            .iter()
            .take(20)
            .map(|d| format!("not settled after {settle:?}: {d}")),
    );
    out
}

/// Waits until every instance is placed and every node's latest set is the API's set for it (at
/// most `settle`), and records how long that took, or which nodes did not get there.
async fn settle_check(
    api: &Api,
    project: &str,
    views: &[(String, Arc<Mutex<NodeView>>)],
    stats: &Stats,
    settle: Duration,
    expect: bool,
) {
    let started = Instant::now();
    loop {
        let view = match api.instances(project).await {
            Ok(v) => v,
            Err(e) => {
                if started.elapsed() > settle {
                    stats.fail(format!("check: the API could not be read: {e}"));
                    return;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let mut failures = Vec::new();
        let mut differ = Vec::new();
        for (name, v) in views {
            let mut v = v.lock().unwrap_or_else(PoisonError::into_inner);
            if let Err(d) = v.compare(name, &view, &mut failures) {
                differ.push(d);
            }
        }
        for f in failures {
            stats.fail(f);
        }
        // Not settled while the scheduler has instances left to place.
        let unplaced = view.values().filter(|(n, _)| n.is_none()).count() as u64;
        if differ.is_empty() && unplaced == 0 && !(expect && view.is_empty()) {
            stats.time("check.settled", started.elapsed());
            stats.add("check.api_instances", view.len() as u64);
            stats.add("check.unplaced", unplaced);
            return;
        }
        if started.elapsed() > settle {
            stats.add("check.unsettled_nodes", differ.len() as u64);
            stats.add("check.unplaced", unplaced);
            for f in unsettled_failures(view.len(), unplaced, expect, &differ, settle) {
                stats.fail(f);
            }
            return;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Prints a phase and appends it to `out` as one JSON line.
fn report(phase: &Phase, out: &Path) -> Res<()> {
    use std::io::Write;
    println!("{}", phase.text());
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(out)?;
    writeln!(f, "{}", serde_json::to_string(phase)?)?;
    Ok(())
}

async fn api_op(
    args: ApiArgs,
    (project, project_key): (String, Option<PathBuf>),
    concurrency: usize,
    out: Option<PathBuf>,
    op: ApiOp,
) -> Res<()> {
    let stats = Arc::new(Stats::default());
    stats.rotate("api");
    needs_a_key(&project, project_key.as_deref())?;
    let api = args.client(project_key.as_deref(), stats.clone())?;
    let base = project_path(&project);
    if matches!(op, ApiOp::Create { .. }) && project_key.is_none() {
        api.make_project(&project).await?;
    }
    let started = Instant::now();
    match op {
        ApiOp::Create {
            prefix,
            from,
            count,
            memory_mib,
        } => {
            let body = serde_json::json!({"spec": {"vcpus": 1, "memory_mib": memory_mib}})
                .to_string()
                .into_bytes();
            let names: Vec<String> = (from..from + count)
                .map(|i| format!("{prefix}{i:06}"))
                .collect();
            each(names, concurrency, move |n| {
                let (api, body) = (api.clone(), body.clone());
                let path = format!("{base}/instances?instance_id={n}");
                async move {
                    let _ = api.call("create", Method::POST, &path, Some(body)).await;
                }
            })
            .await;
        }
        ApiOp::Touch { count } => {
            let all = api.instance_objects(&project).await?;
            let stride = (all.len() / count.max(1)).max(1);
            let picked: Vec<serde_json::Value> =
                all.into_iter().step_by(stride).take(count).collect();
            each(picked, concurrency, move |i| {
                let api = api.clone();
                let path = format!(
                    "{base}/instances/{}",
                    i["metadata"]["name"].as_str().unwrap_or_default()
                );
                // Of an instance that runs too: its size changes only while it is stopped.
                let touched = i["spec"]["user_data"].is_null().then_some("touched");
                let body = serde_json::json!({"spec": {"user_data": touched}})
                    .to_string()
                    .into_bytes();
                async move {
                    let _ = api.call("touch", Method::PATCH, &path, Some(body)).await;
                }
            })
            .await;
        }
    }
    stats.time("api.op_total", started.elapsed());
    let phase = stats.rotate("");
    match out {
        Some(out) => report(&phase, &out)?,
        None => println!("{}", phase.text()),
    }
    Ok(())
}

fn merge(files: &[PathBuf]) -> Res<()> {
    let mut phases: Vec<Phase> = Vec::new();
    for f in files {
        for line in std::fs::read_to_string(f)?.lines() {
            let p: Phase = serde_json::from_str(line)?;
            match phases.iter_mut().find(|q| q.name == p.name) {
                Some(q) => q.merge(&p),
                None => phases.push(p),
            }
        }
    }
    for p in &phases {
        println!("{}", p.text());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SETTLE: Duration = Duration::from_secs(60);

    #[test]
    fn a_recorded_failure_makes_the_run_fail() {
        let stats = Stats::default();
        stats.rotate("p");
        stats.fail("x".into());
        let p = stats.rotate("");
        assert_eq!(failures(&p), 1);
        let e = verdict(failures(&p)).unwrap_err().to_string();
        assert_eq!(e, "1 check failures");
        assert!(verdict(0).is_ok());
        assert_eq!(failures(&Phase::default()), 0);
    }

    #[test]
    fn a_failure_after_the_last_phase_fails_the_run() {
        let out = std::env::temp_dir().join(format!("loadtest-test-{}.jsonl", std::process::id()));
        let stats = Stats::default();
        stats.rotate("last");
        let rest = {
            stats.fail("late".into());
            stats.rotate("after the last phase")
        };
        assert!(finish(0, rest, &out).is_err());
        let text = std::fs::read_to_string(&out).unwrap();
        std::fs::remove_file(&out).unwrap();
        assert!(text.contains("late"));
        // Nothing recorded: no report, no failure.
        assert!(finish(0, Phase::default(), &out).is_ok());
        assert!(!out.exists());
    }

    #[test]
    fn an_unwritable_report_fails_the_run() {
        let out = Path::new("/nonexistent-dir/run.jsonl");
        let stats = Stats::default();
        stats.fail("x".into());
        let rest = stats.rotate("");
        assert!(finish(0, rest, out).is_err());
        assert!(!reported(&Phase::default(), out));
    }

    /// Waits (at most 5 s) until `child` has executed its program: right after `spawn` its name
    /// is still the test binary's. `name` is the kernel's (15 bytes) name of the program.
    fn exec_done(child: &std::process::Child, name: &str) {
        let start = Instant::now();
        loop {
            let found = std::fs::read(format!("/proc/{}/comm", child.id())).unwrap_or_default();
            if found.strip_suffix(b"\n").unwrap_or(&found) == name.as_bytes() {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{} never became {name:?}: {found:?}",
                child.id()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn sleeper() -> std::process::Child {
        let child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        exec_done(&child, "sleep");
        child
    }

    /// Kills the process it is given by its id (a `sleep` of the test's own, by a pid file too),
    /// and is satisfied once every node has a set from a session that began after, or fails when
    /// one has not.
    #[tokio::test]
    async fn the_controller_is_killed_by_its_id_and_its_recovery_timed() {
        use std::os::unix::process::ExitStatusExt;
        let dir = std::env::temp_dir().join(format!("loadtest-kill-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (back, by_file) in [(true, false), (false, false), (true, true)] {
            let mut child = sleeper();
            let target = if by_file {
                let f = dir.join("pid");
                std::fs::write(&f, format!("{}\n", child.id())).unwrap();
                Target::File(f)
            } else {
                Target::Pid(child.id() as i32)
            };
            let view = Arc::new(Mutex::new(NodeView::default()));
            let views = vec![("n1".to_owned(), view.clone())];
            let stats = Arc::new(Stats::default());
            stats.rotate("kill");
            let t = time::OffsetDateTime::now_utc();
            // An old session's set is there from before.
            {
                let mut v = view.lock().unwrap();
                v.begin_session(Instant::now());
                v.take("n1", &[], t, t);
            }
            let restarted = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(400)).await;
                if back {
                    let mut v = view.lock().unwrap();
                    v.begin_session(Instant::now());
                    v.take("n1", &[], t, t);
                }
            });
            kill_controller(
                &target,
                "sleep",
                views,
                stats.clone(),
                Duration::from_secs(3),
            )
            .await;
            restarted.await.unwrap();
            assert_eq!(child.wait().unwrap().signal(), Some(9));
            let p = stats.rotate("");
            assert_eq!(p.counts["controller.killed"], 1);
            assert_eq!(p.hists.contains_key("controller.recovery"), back, "{p:?}");
            assert_eq!(p.failures.len(), usize::from(!back), "{:?}", p.failures);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_one_kill_runs_at_a_time_and_a_panicking_one_frees_the_way() {
        let killing = Arc::new(AtomicBool::new(false));
        let stats = Stats::default();
        stats.rotate("kill");
        let first = claim_kill(&killing, &stats).unwrap();
        assert!(claim_kill(&killing, &stats).is_none());
        assert!(claim_kill(&killing, &stats).is_none());
        drop(first);
        let third = claim_kill(&killing, &stats);
        assert!(third.is_some());
        drop(third);
        // A task that panics while holding it releases it too.
        let held = claim_kill(&killing, &stats).unwrap();
        let panicked = std::thread::spawn(move || {
            let _held = held;
            "x".parse::<u8>().unwrap();
        })
        .join();
        assert!(panicked.is_err());
        assert!(claim_kill(&killing, &stats).is_some());
        assert_eq!(stats.rotate("").counts["controller.kill_ignored"], 2);
    }

    /// A dead process its parent has not reaped is refused, not "killed".
    #[test]
    fn a_zombie_is_not_a_controller() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        exec_done(&child, "true");
        let pid = child.id() as i32;
        // Until it has ended and not been waited for, it is a zombie.
        let start = Instant::now();
        while has_comm(pid, "true").is_ok() {
            assert!(start.elapsed() < Duration::from_secs(5), "never a zombie");
            std::thread::sleep(Duration::from_millis(10));
        }
        let e = has_comm(pid, "true").unwrap_err().to_string();
        assert!(e.contains("zombie"), "{e}");
        child.wait().unwrap();
        // Reaped: gone altogether.
        assert!(has_comm(pid, "true").is_err());
    }

    /// The kernel keeps 15 bytes of a name: a longer expected name matches by its first 15.
    #[test]
    fn a_name_longer_than_the_kernels_is_cut_to_15_bytes() {
        let mut child = sleeper();
        let pid = child.id() as i32;
        assert!(has_comm(pid, "sleep").is_ok());
        assert!(has_comm(pid, "sleepx").is_err());
        assert!(has_comm(pid, "slee").is_err());
        // A script of a long name: its process is named by the script (a link to `sleep` would not
        // do, which may be one program that decides by its name).
        let mut link = std::env::temp_dir();
        link.push(format!("loadtest-a-long-name-{}", std::process::id()));
        std::fs::remove_file(&link).ok();
        std::fs::write(&link, "#!/bin/sh\nwhile :; do sleep 1; done\n").unwrap();
        std::fs::set_permissions(&link, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        // Another test's fork may hold the file open for a moment ("text file busy").
        let mut long = (0..50)
            .find_map(|_| match std::process::Command::new(&link).spawn() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(Duration::from_millis(20));
                    None
                }
                r => Some(r.unwrap()),
            })
            .unwrap();
        let name = link.file_name().unwrap().to_str().unwrap().to_owned();
        assert!(name.len() > 15);
        exec_done(&long, &name[..15]);
        let pid_long = long.id() as i32;
        assert!(
            has_comm(pid_long, &name).is_ok(),
            "the full name: {:?}",
            has_comm(pid_long, &name)
        );
        assert!(
            has_comm(pid_long, &name[..15]).is_ok(),
            "the kernel's 15 bytes"
        );
        assert!(has_comm(pid_long, &name[..14]).is_err());
        for c in [&mut child, &mut long] {
            c.kill().unwrap();
            c.wait().unwrap();
        }
        std::fs::remove_file(&link).unwrap();
    }

    /// A process whose name is not the expected one (a reused id) is left alone.
    #[tokio::test]
    async fn a_process_with_another_name_is_not_killed() {
        let mut child = sleeper();
        let stats = Arc::new(Stats::default());
        stats.rotate("kill");
        let target = Target::Pid(child.id() as i32);
        kill_controller(
            &target,
            "torngatd",
            vec![],
            stats.clone(),
            Duration::from_secs(1),
        )
        .await;
        assert!(
            child.try_wait().unwrap().is_none(),
            "the process was killed"
        );
        child.kill().unwrap();
        child.wait().unwrap();
        let p = stats.rotate("");
        assert!(!p.counts.contains_key("controller.killed"));
        assert_eq!(p.failures.len(), 1);
        assert!(
            p.failures[0].contains("is not \"torngatd\""),
            "{:?}",
            p.failures
        );
    }

    /// An id that no process has (one spawned and already reaped) is a failure, and nothing is
    /// signalled.
    #[tokio::test]
    async fn a_controller_that_is_gone_is_a_failure() {
        let mut child = sleeper();
        let pid = child.id() as i32;
        child.kill().unwrap();
        child.wait().unwrap();
        let stats = Arc::new(Stats::default());
        stats.rotate("kill");
        let target = Target::Pid(pid);
        kill_controller(
            &target,
            "sleep",
            vec![],
            stats.clone(),
            Duration::from_secs(1),
        )
        .await;
        let p = stats.rotate("");
        assert!(!p.counts.contains_key("controller.killed"));
        assert_eq!(p.failures.len(), 1);
    }

    /// A pid file that holds anything but an id of 2 or more kills nothing.
    #[test]
    fn a_pid_file_must_hold_a_process_id() {
        let f = std::env::temp_dir().join(format!("loadtest-pidfile-{}", std::process::id()));
        for bad in ["", "abc", "0", "1", "-1", "-2", "4294967295", "99999999999"] {
            std::fs::write(&f, bad).unwrap();
            assert!(Target::File(f.clone()).pid().is_err(), "{bad:?}");
        }
        std::fs::write(&f, " 1234\n").unwrap();
        assert_eq!(Target::File(f.clone()).pid().unwrap(), 1234);
        std::fs::remove_file(&f).unwrap();
        assert!(Target::File(f).pid().is_err());
    }

    /// A customer's project without a key of theirs is refused before anything is read or a node
    /// starts, not at the first check that asks the API.
    #[tokio::test]
    async fn a_run_on_a_customer_s_project_needs_a_key_at_its_start() {
        let of = |project: &str| {
            let line = format!(
                "x run --prefix p --count 1 --dir /nonexistent --control c --out o --phase-file f \
                 --project {project}"
            );
            match Cli::try_parse_from(line.split_whitespace()).unwrap().cmd {
                Cmd::Run(args) => args,
                _ => unreachable!("the command is `run`"),
            }
        };
        let refused = run(of("acme/load")).await.unwrap_err().to_string();
        assert!(refused.contains("--project-key-file"), "{refused}");
        // With a key, and for a project of the platform's, the run goes on to its nodes' files.
        for project in ["acme/load --project-key-file app.pem", "system/load"] {
            let past = run(of(project)).await.unwrap_err();
            assert!(past.is::<std::io::Error>(), "{project}: {past}");
        }
    }

    /// The process id on the command line is one of 2 or more that fits `pid_t`: a larger value
    /// would wrap to -1 (every process) or a negative group.
    #[test]
    fn the_controller_pid_option_refuses_what_kill_would_misread() {
        let parse = |pid: &str| {
            Cli::try_parse_from([
                "x",
                "run",
                "--prefix",
                "p",
                "--count",
                "1",
                "--dir",
                "d",
                "--control",
                "c",
                "--out",
                "o",
                "--phase-file",
                "f",
                "--controller-pid",
                pid,
            ])
        };
        for bad in [
            "4294967295",
            "4294967294",
            "2147483648",
            "-1",
            "-2",
            "0",
            "1",
            "x",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        for good in ["2", "2147483647"] {
            assert!(parse(good).is_ok(), "{good}");
        }
        // One source of the id only.
        assert!(
            Cli::try_parse_from([
                "x",
                "run",
                "--prefix",
                "p",
                "--count",
                "1",
                "--dir",
                "d",
                "--control",
                "c",
                "--out",
                "o",
                "--phase-file",
                "f",
                "--controller-pid",
                "5",
                "--controller-pid-file",
                "p",
            ])
            .is_err()
        );
    }

    #[test]
    fn unplaced_at_the_timeout_is_a_failure() {
        let f = unsettled_failures(5, 2, false, &[], SETTLE);
        assert_eq!(f.len(), 1);
        assert!(f[0].starts_with("unplaced after"), "{f:?}");
        assert!(f[0].contains("2 instances still have no node"));
    }

    #[test]
    fn none_listed_when_some_are_expected_is_a_failure() {
        let f = unsettled_failures(0, 0, true, &[], SETTLE);
        assert_eq!(f.len(), 1);
        assert!(f[0].starts_with("no instances"), "{f:?}");
        assert!(unsettled_failures(0, 0, false, &[], SETTLE).is_empty());
    }

    #[test]
    fn passing_cases_and_node_differences() {
        assert!(unsettled_failures(3, 0, true, &[], SETTLE).is_empty());
        let f = unsettled_failures(3, 0, true, &["n1: missing 2".into()], SETTLE);
        assert_eq!(f.len(), 1);
        assert!(f[0].starts_with("not settled after"));
    }
}
