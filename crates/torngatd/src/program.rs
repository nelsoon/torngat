//! The controller program (#144 step 1, S1-6): `torngatd controller`, run by
//! `torngat-controller.service` as the user `torngat-controller`, never as root. It holds the
//! controller's state directory (`/var/lib/torngat-controller`, made for it by systemd): the
//! store, the cluster CA, the platform key, its member key and certificates, the copies
//! a restore set aside, `recover.json`. The agent never opens that directory.
//!
//! It takes from the agent, over the agent's socket (`torngat_local`), only what `node.json`
//! says of the node's membership (`hello`) and the relays of its certificates; it reports to the
//! agent what it runs and holds (`report`): its word, relayed in the node's status.
//!
//! - Its own copy of its membership ([`crate::kept`], S1-6b): made from its first `hello` that
//!   names a current membership, before anything else of it; with it, the program started again
//!   runs while the agent's socket is down, and checks the copy against the agent's `hello` when
//!   it comes. Without it, it waits for the agent's socket and runs nothing without a `hello`. A
//!   `hello` that names no membership (or its end) ends it: the agent does not start it then.
//! - A node whose role is the controller's: its store, peer listener and services (`run`'s
//!   controller run, moved as it was), or, after a refused recovery, the endpoint that points
//!   nodes to the leader that refused it. A member that does not vote: its store and listener,
//!   tried again while they cannot start, never reported as running the services, and, as a
//!   controller member, its controller certificate and the keys a leader needs.
//! - The leave guard is its replica's: it reports, about once a second, whether it allows the end
//!   of its membership (`leave_allowed`), which the agent reads before it writes that end. It
//!   records its evidence in its copy first (S1-6b), as it does its answer `left`.
//! - `controller-wipe` ([`wipe`]), run by `torngat-controller-wipe.service` for the agent, empties
//!   what an ended membership left in the directory, only with the program's own evidence that it
//!   ended (or no copy, the program never ran there, and no store).
//!
//! What clients and nodes reach is not this program's but the serving program's ([`crate::serve`],
//! #144 S2-6e), which asks it over the sockets it binds ([`crate::seam_sockets`]).
//!
//! The offline commands, `init` and `restore` included, do their work in its directory in a
//! controller half as its user ([`crate::offline`], S1-7a and S1-7b): no root process opens it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use torngat_api::Name;
use torngat_api::node::{ControllerKeys, MemberKind};
use torngat_local::client::{Client, ClientError};
use torngat_local::message::{Certificate, Chain, Csr, Membership, Outcome, Report};
use torngat_store::NodeId;

use crate::kept::{self, Evidence, Kept};
use crate::member::{self, MemberConfig};
use crate::{Res, meeting};

/// How long a member's store that cannot start waits before it is tried again.
const START_RETRY: Duration = Duration::from_secs(30);
/// How often the program reports, at most, and at least every [`REPORT_AGAIN`].
const REPORT_EVERY: Duration = Duration::from_secs(1);
const REPORT_AGAIN: Duration = Duration::from_secs(10);
/// The wait between two attempts to reach the agent's socket.
const CONNECT_EVERY: Duration = Duration::from_secs(2);

/// The release this program names in its `hello`.
fn release() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// `torngatd controller`'s arguments.
#[derive(Clone)]
pub(crate) struct Args {
    /// Its state directory.
    pub data: PathBuf,
    /// The agent's socket.
    pub socket: PathBuf,
    /// Where a controller that stood down points nodes to the leader (`run_void`).
    pub control: std::net::SocketAddr,
    /// Child form (tests): it ends when its standard input closes, the agent that started it
    /// gone.
    pub with_parent: bool,
    /// Where it binds the seam's sockets (#144 S2-6d).
    pub seam: crate::seam_sockets::SeamAt,
}

/// The program's refusal to start while a recovery of the store was cut short: `torngatd` ends
/// with [`crate::EXIT_RECOVERY_CUT_SHORT`] on it, which the agent relays in the node's status.
#[derive(Debug)]
pub(crate) struct CutShort(String);

impl std::fmt::Display for CutShort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CutShort {}

/// The first thing of each entry that runs as the controller's user (`controller`,
/// `controller-wipe`, `controller-half`; source tests below keep it so). First, the process is
/// made not dumpable (#144 step 1, S1-8): no core dump, and its memory is not readable through
/// `/proc/<pid>/mem` or `ptrace` by its own user either. `execve` sets that back, so each entry
/// does it. Then, refused as root: the controller program runs as its own user (N1).
pub(crate) fn refuse_root() -> Res<()> {
    not_dumpable("controller")?;
    refuse_root_as(rustix::process::geteuid())
}

/// [`refuse_root`] for the effective user `uid`.
fn refuse_root_as(uid: rustix::process::Uid) -> Res<()> {
    never_root(uid, "controller", crate::agent_side::CONTROLLER_USER)
}

/// Makes this process, the `program` program, not dumpable (see [`refuse_root`]).
pub(crate) fn not_dumpable(program: &str) -> Res<()> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| format!("cannot make the {program} program not dumpable: {e}").into())
}

/// Refuses the effective user `uid` if it is root: the `program` program runs as `user`.
pub(crate) fn never_root(uid: rustix::process::Uid, program: &str, user: &str) -> Res<()> {
    if uid.is_root() {
        return Err(format!(
            "the {program} program never runs as root: its unit runs it as the user {user}"
        )
        .into());
    }
    Ok(())
}

/// Ends the process once standard input closes: in the child form, the agent that started it is
/// gone (its end of the pipe closed with it).
pub(crate) fn exit_with_parent() {
    std::thread::spawn(|| {
        use std::io::Read;
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 64];
        while matches!(stdin.read(&mut buf), Ok(n) if n > 0) {}
        tracing::warn!("the agent that started this program is gone: ending");
        crate::exit_now(Ok(()));
    });
}

/// The membership `hello` named: a member section whose membership has not ended.
fn current(m: Option<Membership>) -> Option<(Membership, MemberConfig)> {
    let m = m.filter(|m| !m.end)?;
    let s = m.member.as_ref()?;
    let section = MemberConfig {
        version: member::VERSION,
        id: s.id,
        cluster: s.cluster.clone(),
        kind: s.kind,
        address: s.address,
        bootstrap: s.bootstrap.clone(),
    };
    Some((m, section))
}

/// One `hello` on a new connection to the agent's socket at `path`, `ca` pinned if given. `Ok`
/// with the error when the agent cannot be asked now (no socket, a refusal, a connection that
/// broke): the caller waits or goes on without it. A refusal of this protocol, or an answer that
/// names another CA than the one pinned, ends the program.
async fn hello_once(
    path: &Path,
    ca: Option<Certificate>,
) -> Res<Result<(Client, Option<Membership>), ClientError>> {
    let tried = async {
        let mut c = Client::connect(path, ca).await?;
        let m = c.hello(release()).await?;
        Ok::<_, ClientError>((c, m))
    };
    match tried.await {
        Err(ClientError::Protocol(why)) => Err(format!(
            "the agent speaks another protocol ({why}): this program ends, to be started again \
             from the executable on disk"
        )
        .into()),
        Err(ClientError::CaChanged) => Err(ClientError::CaChanged.into()),
        r => Ok(r),
    }
}

/// [`hello_once`], waiting for the socket while it is not there or refuses (logged once).
async fn hello(path: &Path, ca: Option<Certificate>) -> Res<(Client, Option<Membership>)> {
    let mut logged = false;
    loop {
        match hello_once(path, ca.clone()).await? {
            Ok(r) => return Ok(r),
            Err(e) => {
                if !std::mem::replace(&mut logged, true) {
                    tracing::warn!(socket = %path.display(), error = %e,
                        "waiting for the agent's socket");
                }
            }
        }
        tokio::time::sleep(CONNECT_EVERY).await;
    }
}

/// What the program starts on, in its directory `data` (owner's decision Q7 a): its own copy of
/// its membership ([`Kept`]), checked against the agent's `hello`, and the connection that
/// `hello` came on (`None`: the agent cannot be asked now). `None` when there is nothing to run
/// (the agent names no membership, or its end).
///
/// - No copy: it waits for the agent; the first `hello` that names a current membership is
///   written as the copy (the CA pinned with it), before anything of the membership is opened.
/// - A copy: one `hello` is tried, with the copy's CA pinned. The agent away: it runs on the copy
///   (spec R-d: a voter stays in Raft through an agent outage), unless the copy records the end of
///   its membership: then it waits for the agent (fail closed; fix round 3). Its answer must name
///   the copy's node, member id and cluster (refused otherwise: nothing opened, nothing wiped),
///   and the copy takes its kind, address and services.
async fn start(data: &Path, path: &Path) -> Res<Option<(Option<Client>, Kept)>> {
    let (client, m) = match Kept::read(data)? {
        None => hello(path, None).await?,
        Some(k) => {
            let (client, m) = match hello_once(path, Some(k.ca()?)).await? {
                Ok(r) => r,
                Err(e) if k.ended.is_none() => {
                    tracing::warn!(socket = %path.display(), error = %e, member = k.member.id,
                        "the agent cannot be asked: this program runs on its own copy of its \
                         membership, and asks again");
                    return Ok(Some((None, k)));
                }
                Err(e) => {
                    tracing::warn!(socket = %path.display(), error = %e, member = k.member.id,
                        "the agent cannot be asked, and this program's copy records the end of \
                         its membership: it runs nothing and waits for the agent");
                    hello(path, Some(k.ca()?)).await?
                }
            };
            let Some((m, section)) = current(m) else {
                return Ok(None);
            };
            let taken = k.taking(&m, section)?;
            if taken != k {
                taken.write(data)?;
            }
            return Ok(Some((Some(client), taken)));
        }
    };
    let Some((m, section)) = current(m) else {
        return Ok(None);
    };
    let k = Kept::of(&m, section);
    k.write(data)?;
    Ok(Some((Some(client), k)))
}

/// The program's connections to the agent, for the membership it started with: connected again
/// (with a `hello` first) after any failure; a `hello` that names another membership than its
/// own ends the program with a failure, which its unit (or the agent) starts again for the new
/// one.
pub(crate) struct Agent {
    path: PathBuf,
    /// The CA of its copy of its membership, pinned across restarts.
    ca: Certificate,
    ca_pem: String,
    started: Started,
    /// For the relays.
    conn: tokio::sync::Mutex<Option<Client>>,
    /// For the reports alone: a relay that waits on the leader never holds a report back (the
    /// agent forgets a report after 30 s).
    reports: tokio::sync::Mutex<Option<Client>>,
}

/// What its copy says of the membership, which every later `hello` must say again: its section
/// (the first leader it names, `bootstrap`, aside: the agent removes it once the store knows a
/// voter) and whether it runs the controller's services.
#[derive(Debug, Clone, PartialEq)]
struct Started {
    id: NodeId,
    cluster: String,
    kind: MemberKind,
    address: Option<std::net::SocketAddr>,
    services: bool,
}

impl Started {
    fn of(section: &MemberConfig, services: bool) -> Self {
        Self {
            id: section.id,
            cluster: section.cluster.clone(),
            kind: section.kind,
            address: section.address,
            services,
        }
    }

    /// Why a later `hello`'s answer `m` is not this membership, if it is not (the agent wrote
    /// another section, ended it, or switched the node's role, and its restart of the program was
    /// cut short).
    fn changed(&self, m: Option<Membership>) -> Option<String> {
        let now = current(m).map(|(m, s)| Self::of(&s, m.services));
        (now.as_ref() != Some(self)).then(|| match now {
            None => format!("the agent names no membership now, not member {}", self.id),
            Some(now) => format!(
                "the agent names another membership than this program's (member {} with \
                 services {}, not member {} with services {})",
                now.id, now.services, self.id, self.services
            ),
        })
    }
}

/// A certificate request (DER) as the local protocol carries it.
fn csr(der: &[u8]) -> Res<Csr> {
    Ok(Csr::try_from(torngat_pki::csr_pem(der))?)
}

impl Agent {
    /// An agent at `path` not reached yet, for member `id` of the cluster of `ca_pem` (tests).
    #[cfg(test)]
    pub(crate) fn unreachable(path: &Path, ca_pem: &str, id: NodeId) -> Res<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            ca: Certificate::try_from(ca_pem.to_owned())?,
            ca_pem: ca_pem.to_owned(),
            started: Started {
                id,
                cluster: String::new(),
                kind: MemberKind::Controller,
                address: None,
                services: true,
            },
            conn: tokio::sync::Mutex::new(None),
            reports: tokio::sync::Mutex::new(None),
        })
    }

    /// The agent at `path` for the membership `kept`, asked already on `client` if given.
    fn new(path: &Path, client: Option<Client>, kept: &Kept) -> Res<Self> {
        Ok(Self {
            path: path.to_path_buf(),
            ca: kept.ca()?,
            ca_pem: kept.ca.clone(),
            started: Started::of(&kept.member, kept.services),
            conn: tokio::sync::Mutex::new(client),
            reports: tokio::sync::Mutex::new(None),
        })
    }

    /// The cluster CA's certificate (PEM) of its copy of its membership.
    pub(crate) fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Runs `call` on the relays' connection ([`Self::ask_on`]).
    async fn ask<T>(
        &self,
        call: impl AsyncFnOnce(&mut Client) -> Result<T, ClientError>,
    ) -> Res<T> {
        self.ask_on(&self.conn, call).await
    }

    /// Runs `call` on the connection `conn`, made again first if it was lost. Any failure but a
    /// refusal drops the connection; a refusal of the protocol, or a membership other than this
    /// run's first, ends the program with a failure.
    async fn ask_on<T>(
        &self,
        conn: &tokio::sync::Mutex<Option<Client>>,
        call: impl AsyncFnOnce(&mut Client) -> Result<T, ClientError>,
    ) -> Res<T> {
        let mut conn = conn.lock().await;
        if conn.is_none() {
            // Once: the caller tries again at its own pace.
            let mut c = Client::connect(&self.path, Some(self.ca.clone())).await?;
            let m = match c.hello(release()).await {
                Err(ClientError::Protocol(why)) => crate::exit_now(Err(format!(
                    "the agent speaks another protocol ({why})"
                )
                .into())),
                r => r?,
            };
            if let Some(why) = self.started.changed(m) {
                // A failure: its unit starts it again (`Restart=on-failure`), for what the agent
                // names now.
                crate::exit_now(Err(format!("{why}: ending, to be started again").into()));
            }
            *conn = Some(c);
        }
        let c = conn.as_mut().ok_or("no connection to the agent")?;
        match call(c).await {
            Ok(v) => Ok(v),
            Err(ClientError::Protocol(why)) => crate::exit_now(Err(format!(
                "the agent speaks another protocol ({why})"
            )
            .into())),
            Err(e @ ClientError::Refused(_)) => Err(e.into()),
            Err(e) => {
                *conn = None;
                Err(e.into())
            }
        }
    }

    /// A peer certificate chain (PEM) for member `id`'s request `csr_der`, from the leader.
    pub(crate) async fn peer_certificate(&self, id: NodeId, csr_der: &[u8]) -> Res<String> {
        let csr = csr(csr_der)?;
        let chain = self
            .ask(async move |c: &mut Client| c.peer_certificate(id, csr).await)
            .await?;
        Ok(chain.as_str().to_owned())
    }

    /// A controller certificate chain (PEM) for `csr_der`, asked with `peer_csr_der` (the member
    /// key's request: the leader issues both in one call).
    pub(crate) async fn controller_certificate(
        &self,
        csr_der: &[u8],
        peer_csr_der: &[u8],
    ) -> Res<String> {
        let (csr, peer) = (csr(csr_der)?, csr(peer_csr_der)?);
        let chain = self
            .ask(async move |c: &mut Client| c.controller_certificate(csr, peer).await)
            .await?;
        Ok(chain.as_str().to_owned())
    }

    /// The node's current chain (PEM).
    pub(crate) async fn node_chain(&self) -> Res<String> {
        let chain = self
            .ask(async |c: &mut Client| c.node_chain().await)
            .await?;
        Ok(chain.as_str().to_owned())
    }

    /// The node's certificate request (DER) and its current chain (PEM).
    pub(crate) async fn node_csr(&self) -> Res<(Vec<u8>, String)> {
        let n = self.ask(async |c: &mut Client| c.node_csr().await).await?;
        Ok((n.csr.der(), n.chain.as_str().to_owned()))
    }

    /// Hands the agent a certificate chain (PEM) for the node, which it takes under its own rule.
    pub(crate) async fn node_certificate(&self, pem: &str) -> Res<Outcome> {
        let chain = Chain::try_from(pem.to_owned())?;
        self.ask(async move |c: &mut Client| c.node_certificate(chain).await)
            .await
    }

    async fn report(&self, r: Report) -> Res<()> {
        self.ask_on(&self.reports, async move |c: &mut Client| c.report(r).await)
            .await
    }
}

/// What the program reports to the agent: its whole state, sent when it changes and every
/// [`REPORT_AGAIN`] ([`report`]).
#[derive(Clone, Default)]
pub(crate) struct Reports(Arc<(std::sync::Mutex<Report>, tokio::sync::Notify, AtomicBool)>);

/// How long the customers' program may not have said that it serves before the node's report says so
/// (`customers_api_not_running`, #571): longer than its unit takes to stop it (8 s) and to start it
/// again (2 s) and it to be ready, so that no restart of it, by hand or at an update, is shown.
pub(crate) const CUSTOMERS_AWAY_AFTER: Duration = Duration::from_secs(30);

/// How long the customers' program must have served for its absence to be over: one that ends again
/// and again, each time a moment after it began to serve, is still away.
pub(crate) const CUSTOMERS_BACK_AFTER: Duration = Duration::from_secs(5);

impl Reports {
    fn update(&self, change: impl FnOnce(&mut Report)) {
        change(
            &mut self
                .0
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        self.0.1.notify_one();
    }

    pub(crate) fn now(&self) -> Report {
        self.0
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// It runs the controller's services (from now on).
    pub(crate) fn services(&self, on: bool) {
        self.update(|r| r.services = on.then_some(true));
    }

    /// The ids of the keys a leader needs that it holds, as [`torngat_controller::key_files`]
    /// read them (`held`) or wrote them (`install`): `keys_held` with them.
    pub(crate) fn held_keys(&self, ids: Option<ControllerKeys>) {
        self.update(|r| {
            r.keys_held = ids.is_some();
            r.controller_keys = ids;
        });
    }

    /// What its replica says is wrong with its copy of the store (`member_fault`, #141;
    /// [`meeting::Guard::fault`]), from now on: kept with the rest, so that every report carries
    /// it (the one a `left` sends too); a report goes at once only when it changed. Without one, that
    /// there is no customers' API here ([`Self::customers_away`]): one fault is said at a time.
    pub(crate) fn fault(&self, fault: Option<&str>) {
        let away = self.0.2.load(Ordering::Relaxed);
        let fault = fault
            .or_else(|| away.then_some(torngat_api::node::MEMBER_FAULT_CUSTOMERS_API_NOT_RUNNING));
        if self.now().member_fault.as_deref() != fault {
            self.update(|r| r.member_fault = fault.map(str::to_owned));
        }
    }

    /// Whether the customers' API runs here is said from the next report on, which goes now.
    fn customers_away(&self, away: bool) {
        self.0.2.store(away, Ordering::Relaxed);
        self.0.1.notify_one();
    }

    /// Member `id`'s store has applied its own addition: its first leader removed from the copy in
    /// `data` (never taken again, the agent away or not), and reported for the agent to do the
    /// same in `node.json`.
    pub(crate) fn voters_known(&self, data: &Path, id: NodeId) {
        if let Err(e) = kept::clear_bootstrap(data, id) {
            tracing::warn!(error = %e, member = id,
                "cannot remove the first leader from this program's copy of its membership");
        }
        self.update(|r| r.voters_known = Some(id));
    }

    /// Member `id` (a controller) answers `left` to a controller recovered alone: recorded as the
    /// evidence that its membership ended, in its copy in `data` (S1-6b), then reported at once,
    /// and taken only once the agent wrote the node's leave (it answers the report then). Only
    /// then is it in the reports sent again ([`report`]): a refusal leaves it out, and the answer
    /// is asked again.
    pub(crate) async fn left(&self, agent: &Agent, data: &Path, id: NodeId) -> Res<()> {
        kept::record_end(data, id, Evidence::Left)?;
        let mut r = self.now();
        r.left = Some(id);
        agent.report(r).await?;
        self.update(|r| r.left = Some(id));
        Ok(())
    }
}

/// Follows what the customers' program says of itself (`serves`, `Serving.State` on its socket; #571),
/// for ever: once it was not there for `away`, `reports` say that this controller has no customers'
/// API, until it has served for `back`. A `serves` whose server is gone, or never was (no user for the
/// program on this host image), is one that does not serve. Shown to the operator only: the lead stays
/// where it is (owner's decision Q797 a), and nothing here decides from it.
pub(crate) async fn follow_customers(
    mut serves: tokio::sync::watch::Receiver<bool>,
    reports: Reports,
    (away, back): (Duration, Duration),
) {
    let mut last = tokio::time::Instant::now();
    let mut shown = false;
    loop {
        // An error: no server any more, so no program that serves, whatever was said last.
        let comes = async |serves: &mut tokio::sync::watch::Receiver<bool>| {
            if serves.has_changed().is_err() || serves.wait_for(|s| *s).await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        if !shown
            && tokio::time::timeout_at(last + away, comes(&mut serves))
                .await
                .is_err()
        {
            shown = true;
            tracing::warn!(
                for_s = last.elapsed().as_secs(),
                "the customers' program does not serve: this controller has no customers' API, and \
                 the cluster none if it leads (its log says why)"
            );
            reports.customers_away(true);
        }
        comes(&mut serves).await;
        let gone = serves.wait_for(|s| !*s);
        if tokio::time::timeout(back, gone).await.is_ok() {
            continue;
        }
        if std::mem::take(&mut shown) {
            tracing::info!("the customers' program serves again");
            reports.customers_away(false);
        }
        let _ = serves.wait_for(|s| !*s).await;
        last = tokio::time::Instant::now();
    }
}

/// What the reports say of the leave guard: of member `id`, a voter when `votes`, whose copy of
/// its membership is in `data`.
pub(crate) struct LeaveGuard {
    pub guard: meeting::Guard,
    pub id: NodeId,
    pub votes: bool,
    pub data: PathBuf,
}

/// Whether the guard's evidence is recorded in the copy yet ([`LeaveGuard::allowed`]).
#[derive(Default)]
struct Recorded {
    done: bool,
    /// A failure to record it was logged (once until it passes).
    failing: bool,
}

impl LeaveGuard {
    /// `leave_allowed`: its member's id once the guard has the evidence that its membership ended
    /// and it is recorded in the program's copy (written durably first, once; S1-6b), or once the
    /// copy already records it (a program started again: evidence is kept for good, and a replica
    /// removed since may never give it again; fix round 3). Nothing while the evidence cannot be
    /// recorded.
    fn allowed(&self, recorded: &mut Recorded) -> Option<NodeId> {
        if !recorded.done {
            recorded.done = kept::ended(&self.data, self.id);
        }
        if !recorded.done {
            let why = self.guard.evidence(self.id, self.votes).ok()?;
            if let Err(e) = kept::record_end(&self.data, self.id, why) {
                if !std::mem::replace(&mut recorded.failing, true) {
                    tracing::error!(error = %e, member = self.id,
                        "cannot record the end of this membership: the agent is not told it may \
                         end it (tried again)");
                }
                return None;
            }
            recorded.done = true;
        }
        Some(self.id)
    }
}

/// Sends `reports` to the agent whenever they change, and every [`REPORT_AGAIN`], with whether
/// the leave guard allows its member's end now and what its replica says is wrong with its copy
/// (`member_fault`, #141); for ever. A failure is logged once until a report goes through.
pub(crate) async fn report(agent: Arc<Agent>, reports: Reports, leave: LeaveGuard) {
    let mut last: Option<(Report, tokio::time::Instant)> = None;
    let mut failing = false;
    let mut recorded = Recorded::default();
    loop {
        reports.fault(leave.guard.fault());
        let mut r = reports.now();
        r.leave_allowed = leave.allowed(&mut recorded);
        let due = last
            .as_ref()
            .is_none_or(|(l, at)| *l != r || at.elapsed() >= REPORT_AGAIN);
        if due {
            match agent.report(r.clone()).await {
                Ok(()) => {
                    failing = false;
                    last = Some((r, tokio::time::Instant::now()));
                }
                Err(e) => {
                    if !std::mem::replace(&mut failing, true) {
                        tracing::warn!(error = %e, "cannot report to the agent: tried again");
                    }
                }
            }
        }
        tokio::select! {
            () = reports.0.1.notified() => {}
            () = tokio::time::sleep(REPORT_EVERY) => {}
        }
    }
}

/// `torngatd controller`.
pub(crate) async fn controller(a: Args) -> Res<()> {
    refuse_root()?;
    if a.with_parent {
        exit_with_parent();
    }
    // Made by systemd (`StateDirectory=`, 0700) on a node; by the program itself in the child
    // form. Never by the agent.
    crate::private_dir(&a.data)?;
    let _running = crate::hold_controller_dir(&a.data)?;
    // A recovery cut short refuses before anything else, the agent not asked (a controller that
    // stood down is told apart below, once its membership is known).
    // Its own exit status only for a state file read that says so; a file that cannot be read
    // refuses too, with the status of any failure.
    if let Some(why) = crate::recover::cut_short(&a.data)? {
        return Err(CutShort(why).into());
    }
    let Some((client, m)) = start(&a.data, &a.socket).await? else {
        tracing::info!("this node holds no membership: the controller program has nothing to run");
        return Ok(());
    };
    let agent = Arc::new(Agent::new(&a.socket, client, &m)?);
    let reports = Reports::default();
    let (node, section) = (m.node.clone(), m.member.clone());
    if m.services {
        if section.kind != MemberKind::Controller {
            return Err(
                "the agent gives the controller's role to a member that is not a \
                        controller's: refused"
                    .into(),
            );
        }
        if let Some(leader) = crate::recover::at_start(&a.data, Some(&section))? {
            return crate::run_void(a.data, section.id, agent, reports, a.control, leader).await;
        }
        return crate::run_controller(a.data, node, section, agent, reports, a.seam).await;
    }
    crate::recover::at_start(&a.data, None)?;
    standby(a.data, node, section, agent, reports, &m.ca()?, a.seam).await
}

/// A member that does not vote, in the controller program: its report to the agent, and its store,
/// listener and its serving program's socket, where `seam` says ([`standby_loop`]), until a stop
/// signal or a fault of its store. It never reports that it runs the controller's services.
async fn standby(
    data: PathBuf,
    node: Name,
    m: MemberConfig,
    agent: Arc<Agent>,
    reports: Reports,
    ca: &Certificate,
    seam: crate::seam_sockets::SeamAt,
) -> Res<()> {
    let guard = meeting::Guard::new(tokio::time::Instant::now(), meeting::Timing::DEFAULT);
    tokio::spawn(report(
        agent.clone(),
        reports.clone(),
        LeaveGuard {
            guard: guard.clone(),
            id: m.id,
            votes: false,
            data: data.clone(),
        },
    ));
    let ctx = member::StandbyCtx {
        data: data.clone(),
        ca_der: ca.der(),
        issuer: {
            let (agent, data, node) = (agent.clone(), data.clone(), node.clone());
            Box::new(move |id| member::Issuer::Agent(agent.clone(), data.clone(), node.clone(), id))
        },
        promotion: Some(agent),
        reports,
        failed_starts: Arc::default(),
        // One run for the whole program, whatever its store's starts: the serving program lives
        // as long.
        seam: Some((
            node,
            seam,
            torngat_seam::server::Program::new(torngat_seam::Mode::NoServices),
        )),
        ask: torngat_peer::leader::AskTiming::DEFAULT,
    };
    standby_loop(&ctx, &m, &guard, crate::stop_signal()).await
}

/// Member `m`'s store and listener ([`member::Standby`]), tried again every [`START_RETRY`] while
/// they cannot start (each failure counted in `ctx`), its replica followed by `guard`, until
/// `stop` (`Ok`) or a fault of its store (which ends the program with a failure, for systemd to
/// start it again).
pub(crate) async fn standby_loop(
    ctx: &member::StandbyCtx,
    m: &MemberConfig,
    guard: &meeting::Guard,
    stop: impl std::future::Future<Output = ()>,
) -> Res<()> {
    tokio::pin!(stop);
    let mut standby: Option<member::Standby> = None;
    let mut start_at = tokio::time::Instant::now();
    loop {
        if standby.is_none() && tokio::time::Instant::now() >= start_at {
            match member::Standby::start(ctx, m).await {
                Ok(s) => {
                    guard.follow(s.wired.clone());
                    standby = Some(s);
                }
                Err(e) => {
                    ctx.failed_starts
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tracing::error!(error = %e, member = m.id,
                        "this node's copy of the store cannot start (tried again)");
                    start_at = tokio::time::Instant::now() + START_RETRY;
                }
            }
        }
        let fault = async {
            match &standby {
                Some(s) => s.wired.store.fatal().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            e = fault => {
                if let Some(s) = standby.take() {
                    let _ = s.stop().await;
                }
                return Err(format!("store stopped by a fault: {e}").into());
            }
            () = tokio::time::sleep_until(start_at), if standby.is_none() => {}
            () = &mut stop => {
                tracing::info!("shutting down");
                if let Some(s) = standby.take() {
                    s.stop().await?;
                }
                return Ok(());
            }
        }
    }
}

/// `torngatd controller-wipe`: empties what a membership left in the controller's directory
/// `data` (its store, its member directory with its member key, and the keys a leader needs): only
/// once the agent says the node holds no membership and not the controller's role, and only with
/// the program's own evidence that its membership ended, recorded in its copy (or no copy, the
/// program never ran there, and no store; [`kept::wipe_allowed`]). The copy goes last, so a wipe
/// cut short is finished by the next. A void recovery state of an ended membership is removed; a recovery
/// cut short refuses. What it removed is synced before it exits 0 ([`member::wipe`]).
///
/// Its refusals the agent reports in the node's status (`status.membership`, RR-2) end with their
/// own exit status: [`crate::EXIT_NO_EVIDENCE`], [`crate::EXIT_BUSY`] (the directory held) and
/// [`crate::EXIT_RECOVERY_CUT_SHORT`]; any other failure with 1.
pub(crate) async fn wipe(data: PathBuf, socket: PathBuf) -> Res<()> {
    refuse_root()?;
    crate::private_dir(&data)?;
    let _running = crate::hold_controller_dir(&data)?;
    if let Some(why) = crate::recover::cut_short(&data)? {
        return Err(CutShort(why).into());
    }
    let ca = Kept::read(&data)?.map(|k| k.ca()).transpose()?;
    let (_client, m) = hello(&socket, ca).await?;
    if let Some(m) = &m
        && (m.member.is_some() || m.services)
    {
        return Err(
            "the node holds a membership or the controller's role: nothing is wiped".into(),
        );
    }
    kept::wipe_allowed(&data)?;
    crate::recover::at_start(&data, None)?;
    member::wipe(&data)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use torngat_local::message::{Code, Refusal};

    /// N1 (#144 step 1, S1-6): the controller program refuses to run as root, whatever starts
    /// it, before it opens anything; any other user is let through.
    #[test]
    fn the_controller_program_never_runs_as_root() {
        let e = refuse_root_as(rustix::process::Uid::ROOT)
            .unwrap_err()
            .to_string();
        assert!(e.contains("never runs as root"), "{e}");
        let user = rustix::process::Uid::from_raw(64_000);
        assert!(refuse_root_as(user).is_ok());
        // First thing done by both of its commands.
        let text = include_str!("program.rs");
        let code = text.split("#[cfg(test)]\nmod tests").next().unwrap();
        // (Signatures without their opening brace: the source scans of other tests count braces.)
        for start in [
            "pub(crate) async fn controller(a: Args) -> Res<()>",
            "pub(crate) async fn wipe(data: PathBuf, socket: PathBuf) -> Res<()>",
        ] {
            let at = code.find(start).expect(start) + start.len();
            let body = code[at..].trim_start().strip_prefix('\u{7b}').expect(start);
            assert!(body.trim_start().starts_with("refuse_root()?;"), "{start}");
        }
    }

    /// N7 (#144 step 1, S1-8): the first call of each entry, [`refuse_root`], makes the process
    /// not dumpable. In a child process of this test: the flag is the whole process's.
    #[test]
    fn the_controller_program_makes_itself_not_dumpable() {
        use rustix::process::{DumpableBehavior, dumpable_behavior};
        const CHILD: &str = "TORNGAT_TEST_NOT_DUMPABLE";
        const NAME: &str = "program::tests::the_controller_program_makes_itself_not_dumpable";
        if std::env::var_os(CHILD).is_some() {
            assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::Dumpable);
            // Refused or not (a test run as root), the flag is set first.
            let _ = refuse_root();
            assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{said}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(said.contains("1 passed"), "{said}");
    }

    /// An agent that answers `hello` with `membership` and refuses everything else, counting
    /// the `hello`s.
    pub(crate) struct Fake {
        membership: Option<Membership>,
        hellos: std::sync::atomic::AtomicUsize,
        /// `node_chain`, and a report that says `left`, answer only after an hour.
        slow: bool,
        reports: std::sync::atomic::AtomicUsize,
        /// The last report it took.
        last: std::sync::Mutex<Option<Report>>,
        /// The node's chain and its key's request, when set.
        pub node: std::sync::Mutex<Option<(Chain, Csr)>>,
        pub node_csrs: std::sync::atomic::AtomicUsize,
    }

    /// A `hello` answer: member 5 (a standby) when `member`, with `services`.
    pub(crate) fn held(member: bool, services: bool) -> Membership {
        let ca = torngat_pki::Ca::generate().unwrap();
        Membership {
            node: Name::new("n1").unwrap(),
            ca: Certificate::try_from(ca.cert_pem().to_string()).unwrap(),
            member: member.then(|| torngat_local::message::Member {
                id: 5,
                cluster: "11".repeat(16),
                kind: MemberKind::NonVoting,
                address: None,
                bootstrap: None,
            }),
            services,
            end: false,
        }
    }

    impl torngat_local::server::Handler for Fake {
        async fn hello(&self) -> Result<Option<Membership>, Refusal> {
            self.hellos
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.membership.clone())
        }
        async fn peer_certificate(&self, _: u64, _: Csr) -> Result<Chain, Refusal> {
            Err(Refusal::new(Code::Unavailable, "fake"))
        }
        async fn controller_certificate(&self, _: Csr, _: Csr) -> Result<Chain, Refusal> {
            Err(Refusal::new(Code::Unavailable, "fake"))
        }
        async fn node_csr(&self) -> Result<torngat_local::message::NodeCsr, Refusal> {
            self.node_csrs
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (chain, csr) = self
                .node
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| Refusal::new(Code::Unavailable, "fake"))?;
            Ok(torngat_local::message::NodeCsr { csr, chain })
        }
        async fn node_chain(&self) -> Result<Chain, Refusal> {
            if self.slow {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
            let node = self.node.lock().unwrap().clone();
            node.map(|(chain, _)| chain)
                .ok_or_else(|| Refusal::new(Code::Unavailable, "fake"))
        }
        async fn node_certificate(&self, _: Chain) -> Result<Outcome, Refusal> {
            Err(Refusal::new(Code::Unavailable, "fake"))
        }
        async fn report(&self, r: Report) -> Result<(), Refusal> {
            if self.slow && r.left.is_some() {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
            self.reports
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            *self.last.lock().unwrap() = Some(r);
            Ok(())
        }
    }

    /// The controller program in `dir/c` against a fake agent on `dir/run/agent.sock`.
    pub(crate) async fn against_fake(
        dir: &Path,
        membership: Option<Membership>,
    ) -> (Args, Arc<Fake>) {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let run = dir.join("run");
        std::fs::create_dir(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        let meta = std::fs::metadata(&run).unwrap();
        let socket = run.join("agent.sock");
        let server = torngat_local::server::Server::bind(&torngat_local::server::Config {
            path: socket.clone(),
            group: meta.gid(),
            peer_uid: meta.uid(),
        })
        .unwrap();
        let slow = membership
            .as_ref()
            .is_some_and(|m| m.node.as_str() == "slow");
        let fake = Arc::new(Fake {
            membership,
            hellos: Default::default(),
            slow,
            reports: Default::default(),
            last: Default::default(),
            node: Default::default(),
            node_csrs: Default::default(),
        });
        tokio::spawn(server.serve(fake.clone(), std::future::pending()));
        let args = Args {
            data: dir.join("c"),
            socket,
            control: "127.0.0.1:1".parse().unwrap(),
            with_parent: false,
            seam: crate::seam_sockets::SeamAt::Test(dir.join("seam")),
        };
        (args, fake)
    }

    /// The program asks the agent before it opens anything: with no membership it ends at once,
    /// its directory holding no store and no keys.
    #[tokio::test]
    async fn with_no_membership_the_program_ends_and_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (args, fake) = against_fake(dir.path(), None).await;
        let data = args.data.clone();
        tokio::time::timeout(Duration::from_secs(30), controller(args))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fake.hellos.load(std::sync::atomic::Ordering::SeqCst), 1);
        for made in ["store", "pki", "keys", "member"] {
            assert!(!data.join(made).exists(), "{made}");
        }
    }

    /// #144 step 1, S1-7b (Q16 a): the program's refusal on a recovery cut short is the one error
    /// `torngatd` ends with [`crate::EXIT_RECOVERY_CUT_SHORT`] on, whatever the state file holds
    /// (a phase that refuses, or text that does not parse); any other failure ends with 1.
    #[tokio::test]
    async fn a_recovery_cut_short_ends_the_program_with_its_own_status() {
        // A state file that cannot be read (here, a directory) refuses, with the status of any
        // failure: it is not known to be a recovery cut short.
        let dir = tempfile::tempdir().unwrap();
        let (args, _fake) = against_fake(dir.path(), None).await;
        crate::private_dir(&args.data).unwrap();
        std::fs::create_dir(args.data.join("recover.json")).unwrap();
        let e = controller(args).await.unwrap_err();
        assert!(!e.is::<CutShort>(), "{e}");
        assert_eq!(crate::exit_status(&*e), 1);
        for state in [&br#"{"phase":"swap","version":1}"#[..], b"not json"] {
            let dir = tempfile::tempdir().unwrap();
            let (args, _fake) = against_fake(dir.path(), None).await;
            crate::private_dir(&args.data).unwrap();
            std::fs::write(args.data.join("recover.json"), state).unwrap();
            let e = controller(args).await.unwrap_err();
            assert!(e.is::<CutShort>(), "{e}");
            assert_eq!(crate::exit_status(&*e), crate::EXIT_RECOVERY_CUT_SHORT);
        }
        let other: Box<dyn std::error::Error + Send + Sync> = "the socket is gone".into();
        assert_eq!(crate::exit_status(&*other), 1);
    }

    /// A recovery cut short (`recover.json`, of any phase but `void`) refuses before the agent
    /// is asked anything; a controller that stood down (`void`) goes on to ask it.
    #[tokio::test]
    async fn a_recovery_cut_short_refuses_before_the_agent_is_asked() {
        let dir = tempfile::tempdir().unwrap();
        let (args, fake) = against_fake(dir.path(), None).await;
        crate::private_dir(&args.data).unwrap();
        let state = args.data.join("recover.json");
        std::fs::write(&state, br#"{"phase":"forced","version":1}"#).unwrap();
        let again = args.clone();
        let e = controller(args).await.unwrap_err().to_string();
        assert!(e.contains("was cut short"), "{e}");
        assert_eq!(fake.hellos.load(std::sync::atomic::Ordering::SeqCst), 0);
        let void = serde_json::json!({
            "phase": "void", "version": 1, "cluster": "11".repeat(16), "id": 1,
            "forced": {"term": 1, "leader": 1, "index": 1},
            "leader": {"id": 2, "node": "k2", "control": "127.0.0.1:9"},
        });
        std::fs::write(&state, void.to_string()).unwrap();
        tokio::time::timeout(Duration::from_secs(30), controller(again))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fake.hellos.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The directory `d` of member 5 whose copy names the CA of `m`, with its evidence `ended`
    /// (no copy with `None`): a store and a member key.
    fn fill(d: &Path, m: &Membership, ended: Option<Option<Evidence>>) {
        crate::private_dir(d).unwrap();
        std::fs::create_dir_all(d.join("store/log")).unwrap();
        crate::member_key::MemberKey::load_or_make(d, 5).unwrap();
        if let Some(ended) = ended {
            Kept {
                ended,
                ..crate::kept::tests::sample(m.ca.as_str())
            }
            .write(d)
            .unwrap();
        }
    }

    /// The wipe empties the controller's directory (its member key with it) only when the agent
    /// says the node holds no member section and is not to run the controller's services (the
    /// check on the node's role, `node.json`, which the program cannot read), and (S1-6b, spec L3
    /// and H3) only with the program's own evidence that the membership ended, or with no copy (the
    /// program never ran there) and no store. The agent's word alone wipes nothing. Changed by
    /// S1-6b fix round 1 (before: with no copy it wiped a directory whose store held a log): no
    /// copy beside a store is refused, and the case that wipes with no copy has an empty store.
    #[tokio::test]
    async fn the_wipe_empties_the_directory_only_when_the_agent_says_no_membership() {
        let key = |d: &Path| crate::member_key::path(d, 5);
        let none = held(false, false);
        let evidence = Some(Some(Evidence::Records));
        for (said, ended, why) in [
            (held(true, false), evidence, "a membership"),
            (held(false, true), evidence, "a membership"),
            (none.clone(), Some(None), "no evidence"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (args, _) = against_fake(dir.path(), Some(said.clone())).await;
            fill(&args.data, &said, ended);
            let e = wipe(args.data.clone(), args.socket)
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains("nothing is wiped"), "{why}: {e}");
            assert!(args.data.join("store/log").exists() && key(&args.data).exists());
            assert!(crate::kept::path(&args.data).exists());
        }
        // No copy beside a store: refused.
        let dir = tempfile::tempdir().unwrap();
        let (args, _) = against_fake(dir.path(), Some(none.clone())).await;
        fill(&args.data, &none, None);
        let e = wipe(args.data.clone(), args.socket)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("nothing is wiped"), "no copy: {e}");
        assert!(args.data.join("store/log").exists() && key(&args.data).exists());
        for ended in [None, evidence] {
            let dir = tempfile::tempdir().unwrap();
            let (args, _) = against_fake(dir.path(), Some(none.clone())).await;
            fill(&args.data, &none, ended);
            if ended.is_none() {
                std::fs::remove_dir(args.data.join("store/log")).unwrap();
            }
            wipe(args.data.clone(), args.socket).await.unwrap();
            for gone in ["store", "member"] {
                assert!(!args.data.join(gone).exists(), "{gone}");
            }
        }
    }

    /// RR-2 (#240, owner's decision Q50 a): the wipe's refusals that the agent reports end with
    /// their own exit status: no evidence that the membership ended (a copy without it, or a store
    /// without a copy) [`crate::EXIT_NO_EVIDENCE`], the directory held by another process
    /// [`crate::EXIT_BUSY`], a recovery cut short [`crate::EXIT_RECOVERY_CUT_SHORT`]; any other
    /// refusal (here the agent naming a membership) 1. A wipe that runs exits 0.
    #[tokio::test]
    async fn the_wipe_s_refusals_end_with_their_own_exit_status() {
        let none = held(false, false);
        let evidence = Some(Some(Evidence::Records));
        let refused = |e: &crate::Res<()>| crate::exit_status(&**e.as_ref().unwrap_err());
        for (ended, status) in [
            (Some(None), crate::EXIT_NO_EVIDENCE),
            (None, crate::EXIT_NO_EVIDENCE),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (args, _) = against_fake(dir.path(), Some(none.clone())).await;
            fill(&args.data, &none, ended);
            let e = wipe(args.data.clone(), args.socket).await;
            assert_eq!(refused(&e), status, "{ended:?}");
        }
        let dir = tempfile::tempdir().unwrap();
        let (args, _) = against_fake(dir.path(), Some(none.clone())).await;
        fill(&args.data, &none, evidence);
        std::fs::write(args.data.join("recover.json"), b"not json").unwrap();
        let e = wipe(args.data.clone(), args.socket.clone()).await;
        assert_eq!(refused(&e), crate::EXIT_RECOVERY_CUT_SHORT);
        std::fs::remove_file(args.data.join("recover.json")).unwrap();
        let held_by_another = crate::hold_state(&args.data).unwrap();
        let e = wipe(args.data.clone(), args.socket.clone()).await;
        assert_eq!(refused(&e), crate::EXIT_BUSY);
        // The controller's directory: no join takes it, so its message names none (#227).
        let said = e.unwrap_err().to_string();
        assert_eq!(
            said,
            format!(
                "{}: torngatd is running on this state directory (stop it first: `systemctl \
                 stop torngatd torngat-controller`)",
                args.data.display()
            )
        );
        drop(held_by_another);
        wipe(args.data.clone(), args.socket).await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let member = held(true, false);
        let (args, _) = against_fake(dir.path(), Some(member.clone())).await;
        fill(&args.data, &member, evidence);
        let e = wipe(args.data.clone(), args.socket).await;
        assert_eq!(refused(&e), 1);
    }

    /// A later `hello` must name the membership of the first, but for the first leader named
    /// (`bootstrap`, which the agent removes): another section, other services (a switch whose
    /// restart was cut short), or none end the program.
    #[test]
    fn a_later_hello_must_name_the_first_membership() {
        let first = held(true, false);
        let (m, s) = current(Some(first.clone())).unwrap();
        let started = Started::of(&s, m.services);
        assert_eq!(started.changed(Some(first.clone())), None);
        let mut boot = first.clone();
        boot.member.as_mut().unwrap().bootstrap = Some(torngat_api::node::MemberLeader {
            id: 1,
            node: Name::new("ctl").unwrap(),
            address: "192.0.2.1:7445".parse().unwrap(),
            spki_sha256: "ab".repeat(32),
        });
        assert_eq!(started.changed(Some(boot)), None);
        let change = |f: &dyn Fn(&mut Membership)| {
            let mut m = first.clone();
            f(&mut m);
            started.changed(Some(m))
        };
        for (what, why) in [
            ("services", change(&|m| m.services = true)),
            ("id", change(&|m| m.member.as_mut().unwrap().id = 6)),
            (
                "cluster",
                change(&|m| m.member.as_mut().unwrap().cluster = "22".repeat(16)),
            ),
            (
                "kind",
                change(&|m| m.member.as_mut().unwrap().kind = MemberKind::Controller),
            ),
            (
                "address",
                change(&|m| {
                    m.member.as_mut().unwrap().address = Some("192.0.2.2:7445".parse().unwrap())
                }),
            ),
            ("end", change(&|m| m.end = true)),
            ("no section", change(&|m| m.member = None)),
        ] {
            assert!(why.is_some(), "{what}");
        }
        assert!(started.changed(None).is_some());
    }

    /// The program's connection to the fake agent at `args`.
    pub(crate) async fn connected(args: &Args) -> Arc<Agent> {
        let (client, m) = hello(&args.socket, None).await.unwrap();
        let (m, section) = current(m).unwrap();
        Arc::new(Agent::new(&args.socket, Some(client), &Kept::of(&m, section)).unwrap())
    }

    /// Q7 a, spec R-d: with its own copy of its membership, the program started again runs on it
    /// at once while the agent cannot be asked (no socket); without one it waits for the agent.
    #[tokio::test]
    async fn the_program_starts_on_its_own_copy_while_the_agent_is_away() {
        let dir = tempfile::tempdir().unwrap();
        let (data, socket) = (dir.path().join("c"), dir.path().join("none.sock"));
        crate::private_dir(&data).unwrap();
        let waiting = tokio::time::timeout(Duration::from_secs(3), start(&data, &socket)).await;
        assert!(waiting.is_err(), "started without a copy or an agent");
        let copy = held(true, false);
        fill(&data, &copy, Some(None));
        let (client, kept) = tokio::time::timeout(Duration::from_secs(10), start(&data, &socket))
            .await
            .expect("waited for the agent")
            .unwrap()
            .unwrap();
        assert!(client.is_none());
        assert_eq!(Some(kept), Kept::read(&data).unwrap());
    }

    /// Q7 a, H2, H4: the copy is made from the first `hello` (its CA pinned with it); a later
    /// start checks the agent's `hello` against it: another CA, member id or cluster is refused,
    /// the copy kept as it was; a switch is taken; an end is nothing to run, and wipes nothing.
    #[tokio::test]
    async fn the_copy_is_made_from_the_first_hello_and_checked_at_each_start() {
        let dir = tempfile::tempdir().unwrap();
        let first = held(true, false);
        let (args, _) = against_fake(dir.path(), Some(first.clone())).await;
        let data = args.data.clone();
        crate::private_dir(&data).unwrap();
        let (_, kept) = start(&data, &args.socket).await.unwrap().unwrap();
        assert_eq!(Kept::read(&data).unwrap(), Some(kept.clone()));
        assert_eq!((kept.member.id, kept.ca.as_str()), (5, first.ca.as_str()));
        let asked = async |said: Membership| {
            let other = tempfile::tempdir().unwrap();
            let (a, _) = against_fake(other.path(), Some(said)).await;
            start(&data, &a.socket).await
        };
        let change = |f: &dyn Fn(&mut Membership)| {
            let mut m = first.clone();
            f(&mut m);
            m
        };
        for (what, said) in [
            ("ca", held(true, false)),
            ("id", change(&|m| m.member.as_mut().unwrap().id = 6)),
            (
                "cluster",
                change(&|m| m.member.as_mut().unwrap().cluster = "22".repeat(16)),
            ),
        ] {
            assert!(asked(said).await.is_err(), "{what}");
            assert_eq!(Kept::read(&data).unwrap(), Some(kept.clone()), "{what}");
        }
        let (_, switched) = asked(change(&|m| m.services = true))
            .await
            .unwrap()
            .unwrap();
        assert!(switched.services);
        assert_eq!(Kept::read(&data).unwrap(), Some(switched.clone()));
        assert!(asked(change(&|m| m.end = true)).await.unwrap().is_none());
        assert_eq!(Kept::read(&data).unwrap(), Some(switched));
    }

    /// S1-6b: the end of its membership is allowed to the agent (`leave_allowed`) only once the
    /// guard's evidence is recorded in the copy; no evidence, or one it cannot record, allows
    /// nothing.
    #[tokio::test]
    async fn leave_allowed_is_reported_only_once_its_evidence_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fill(d, &held(true, false), Some(None));
        let leave = |guard, id| LeaveGuard {
            guard,
            id,
            votes: false,
            data: d.to_path_buf(),
        };
        let held_back = leave(
            meeting::Guard::new(tokio::time::Instant::now(), meeting::Timing::QUICK),
            5,
        );
        assert_eq!(held_back.allowed(&mut Recorded::default()), None);
        assert_eq!(Kept::read(d).unwrap().unwrap().ended, None);
        let other = leave(meeting::Guard::open(), 6);
        assert_eq!(
            other.allowed(&mut Recorded::default()),
            None,
            "not recorded"
        );
        let open = leave(meeting::Guard::open(), 5);
        assert_eq!(open.allowed(&mut Recorded::default()), Some(5));
        assert_eq!(
            Kept::read(d).unwrap().unwrap().ended,
            Some(Evidence::Records)
        );
    }

    /// S1-6b fix round 3 (N1): evidence already recorded in the copy (a program started again
    /// after it recorded it) allows the end of that member at once, without the guard's evidence
    /// again (a replica removed since may never give it); not of another member.
    #[tokio::test]
    async fn a_recorded_end_is_reported_again_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fill(d, &held(true, false), Some(Some(Evidence::Left)));
        let leave = |id| LeaveGuard {
            guard: meeting::Guard::new(tokio::time::Instant::now(), meeting::Timing::QUICK),
            id,
            votes: false,
            data: d.to_path_buf(),
        };
        assert_eq!(leave(5).allowed(&mut Recorded::default()), Some(5));
        assert_eq!(leave(6).allowed(&mut Recorded::default()), None);
        assert_eq!(
            Kept::read(d).unwrap().unwrap().ended,
            Some(Evidence::Left),
            "kept as it was"
        );
    }

    /// S1-6b fix round 3 (N2): a copy that records the end of its membership is not run on while
    /// the agent cannot be asked (fail closed): the program waits for the agent's `hello`, and
    /// takes what it says once it answers (here: no membership, nothing to run).
    #[tokio::test]
    async fn a_copy_that_records_its_end_waits_for_the_agent() {
        let dir = tempfile::tempdir().unwrap();
        let none = dir.path().join("none.sock");
        // The agent now names no membership, under the copy's CA.
        let said = held(false, false);
        let (args, _) = against_fake(dir.path(), Some(said.clone())).await;
        fill(&args.data, &said, Some(Some(Evidence::Records)));
        let waiting = tokio::time::timeout(Duration::from_secs(3), start(&args.data, &none)).await;
        assert!(waiting.is_err(), "ran on a copy that records its end");
        let started =
            tokio::time::timeout(Duration::from_secs(10), start(&args.data, &args.socket))
                .await
                .expect("did not ask the agent")
                .unwrap();
        assert!(started.is_none(), "nothing to run");
    }

    /// Q6 a: its answer `left` to a controller recovered alone is recorded as its evidence before
    /// the agent is told.
    #[tokio::test]
    async fn left_is_recorded_as_the_evidence_before_it_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let said = held(true, false);
        let (args, fake) = against_fake(dir.path(), Some(said.clone())).await;
        fill(&args.data, &said, Some(None));
        let agent = connected(&args).await;
        let reports = Reports::default();
        reports.left(&agent, &args.data, 5).await.unwrap();
        assert_eq!(fake.reports.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            Kept::read(&args.data).unwrap().unwrap().ended,
            Some(Evidence::Left)
        );
        assert_eq!(reports.now().left, Some(5));
    }

    /// #141 PR 2: the member fault its replica says is kept with the reports, so that every report
    /// carries it, the one a `left` sends included (it does not flap off and on); set again to the
    /// same, nothing changes; cleared, it goes.
    #[tokio::test]
    async fn the_member_fault_is_in_every_report_a_left_s_included() {
        let dir = tempfile::tempdir().unwrap();
        let said = held(true, false);
        let (args, fake) = against_fake(dir.path(), Some(said.clone())).await;
        fill(&args.data, &said, Some(None));
        let agent = connected(&args).await;
        let reports = Reports::default();
        reports.fault(Some("cannot_catch_up"));
        assert_eq!(
            reports.now().member_fault.as_deref(),
            Some("cannot_catch_up")
        );
        reports.fault(Some("cannot_catch_up"));
        reports.left(&agent, &args.data, 5).await.unwrap();
        let sent = fake.last.lock().unwrap().clone().unwrap();
        assert_eq!(
            (sent.left, sent.member_fault.as_deref()),
            (Some(5), Some("cannot_catch_up"))
        );
        reports.fault(None);
        assert_eq!(reports.now().member_fault, None);
        assert_eq!(reports.now().left, Some(5));
    }

    /// #571: the report says that the customers' API does not run here once its program did not say for
    /// 30 s that it serves; no restart is said, a program that ends within 5 s each time is, and it is no
    /// more once the program served for 5 s. A fault of the store's copy is said before it, and it
    /// is said again after that one.
    #[tokio::test(start_paused = true)]
    async fn the_report_says_when_the_customers_program_stays_away() {
        const NOT_RUNNING: Option<&str> = Some("customers_api_not_running");
        let reports = Reports::default();
        let said = |store: Option<&str>| {
            reports.fault(store);
            reports.now().member_fault
        };
        let after = |s: u64| tokio::time::sleep(Duration::from_secs(s));
        let (says, serves) = tokio::sync::watch::channel(false);
        let waits = (CUSTOMERS_AWAY_AFTER, CUSTOMERS_BACK_AFTER);
        let follows = tokio::spawn(follow_customers(serves, reports.clone(), waits));
        // Never there.
        after(29).await;
        assert_eq!(said(None), None);
        after(2).await;
        assert_eq!(said(None).as_deref(), NOT_RUNNING);
        assert_eq!(
            said(Some("cannot_catch_up")).as_deref(),
            Some("cannot_catch_up")
        );
        assert_eq!(said(None).as_deref(), NOT_RUNNING);
        // There, and gone again after a moment: away still. Then it stays.
        says.send_replace(true);
        after(3).await;
        says.send_replace(false);
        after(3).await;
        assert_eq!(said(None).as_deref(), NOT_RUNNING);
        says.send_replace(true);
        after(6).await;
        assert_eq!(said(None), None);
        // A restart that takes a while.
        says.send_replace(false);
        after(25).await;
        says.send_replace(true);
        after(20).await;
        assert_eq!(said(None), None);
        // It ends again and again, each time after a moment.
        for _ in 0..12 {
            says.send_replace(false);
            after(2).await;
            says.send_replace(true);
            after(1).await;
        }
        assert_eq!(said(None).as_deref(), NOT_RUNNING);
        after(5).await;
        assert_eq!(said(None), None);
        // Its server gone, as on a node without the program's user from the start.
        drop(says);
        after(31).await;
        assert_eq!(said(None).as_deref(), NOT_RUNNING);
        follows.abort();
    }

    /// A relay that waits on the agent (here an hour) holds no report back: reports have a
    /// connection of their own, so the agent never takes the program for gone while it relays.
    #[tokio::test]
    async fn a_relay_that_waits_holds_no_report_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut slow = held(true, false);
        slow.node = Name::new("slow").unwrap();
        let (args, fake) = against_fake(dir.path(), Some(slow)).await;
        let agent = connected(&args).await;
        let relaying = tokio::spawn({
            let agent = agent.clone();
            async move { agent.node_chain().await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        tokio::time::timeout(Duration::from_secs(5), agent.report(Report::default()))
            .await
            .expect("the report waited on the relay")
            .unwrap();
        assert_eq!(fake.reports.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!relaying.is_finished());
        relaying.abort();
    }

    /// A `left` goes into the reports sent again (every [`REPORT_AGAIN`], or at any change) only
    /// once the agent took it: while its own report waits on the agent, the others do not carry
    /// it, so that a failure of its own cannot come after the agent acted on another's.
    #[tokio::test]
    async fn left_is_sent_again_only_once_the_agent_took_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut slow = held(true, false);
        slow.node = Name::new("slow").unwrap();
        let (args, _fake) = against_fake(dir.path(), Some(slow)).await;
        let agent = connected(&args).await;
        let reports = Reports::default();
        let data = args.data.clone();
        let sending = tokio::spawn({
            let reports = reports.clone();
            async move { reports.left(&agent, &data, 5).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!sending.is_finished());
        assert_eq!(reports.now().left, None, "carried before the agent took it");
        sending.abort();
    }

    /// N1: its units run it as its own user, never root, with no capabilities, without access to
    /// the node's state directory nor (#144 S2-8d) to the host's shared memory and message queues,
    /// and nothing enables them (the agent starts them).
    #[test]
    fn its_units_run_it_as_its_own_user_without_the_node_s_state() {
        for unit in [
            include_str!(
                "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller.service"
            ),
            include_str!(
                "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-wipe.service"
            ),
        ] {
            let lines: Vec<&str> = unit.lines().map(str::trim).collect();
            for want in [
                "User=torngat-controller",
                "Group=torngat-controller",
                "StateDirectory=torngat-controller",
                "StateDirectoryMode=0700",
                "NoNewPrivileges=yes",
                "CapabilityBoundingSet=",
                "AmbientCapabilities=",
                "ProtectSystem=strict",
                "PrivateIPC=yes",
                "UMask=0077",
                "LimitCORE=0",
            ] {
                assert!(lines.contains(&want), "{want}");
            }
            let hidden = lines
                .iter()
                .find_map(|l| l.strip_prefix("InaccessiblePaths="))
                .unwrap();
            for want in ["-/var/lib/torngat", "-/dev/shm", "-/dev/mqueue"] {
                assert!(hidden.split_whitespace().any(|p| p == want), "{want}");
            }
            assert!(!lines.contains(&"[Install]"), "enabled by nothing");
            if unit.contains("ExecStart=/usr/bin/torngatd controller\n") {
                // Restarted after each failure, never given up on (the "every 2 s" of the docs).
                for want in [
                    "Restart=on-failure",
                    "RestartSec=2s",
                    "StartLimitIntervalSec=0",
                ] {
                    assert!(lines.contains(&want), "{want}");
                }
            }
            assert!(!lines.iter().any(|l| l.starts_with("User=root")));
        }
    }
}
