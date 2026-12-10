//! The controller program (#144 step 1, S1-6): `torngatd controller`, run by
//! `torngat-controller.service` as the user `torngat-controller`, never as root. It holds the
//! controller's state directory (`/var/lib/torngat-controller`, made for it by systemd): the
//! store, the cluster CA, the platform key, its member key and certificates, uploads, the copies
//! a restore set aside, `recover.json`. The agent never opens that directory.
//!
//! It takes from the agent, over the agent's socket (`torngat_local`), only what `node.json`
//! says of the node's membership (`hello`) and the relays of its certificates; it reports to the
//! agent what it runs and holds (`report`): its word, relayed in the node's status.
//!
//! - It waits for the agent's socket at its start, and runs nothing without a `hello`: a node
//!   without a membership has nothing to run, and the program ends (the agent does not start it
//!   then).
//! - A node whose role is the controller's: its store, peer listener and services (`run`'s
//!   controller run, moved as it was), or, after a refused recovery, the endpoint that points
//!   nodes to the leader that refused it. A member that does not vote: its store and listener,
//!   tried again while they cannot start, and, as a controller member, its controller
//!   certificate and the keys a leader needs.
//! - The leave guard is its replica's: it reports, about once a second, whether it allows the end
//!   of its membership (`leave_allowed`), which the agent reads before it writes that end.
//! - `controller-wipe` ([`wipe`]), run by `torngat-controller-wipe.service` for the agent, empties
//!   what an ended membership left in the directory, as `run` did at its start on a plain node.
//!
//! What it does not do yet (S1-6b): keep its own copy of the membership, pin the CA on disk, and
//! wipe only on its own evidence; and (S1-7) the offline commands still open its directory as
//! root.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use torngat_api::Name;
use torngat_api::node::{ControllerKeys, MemberKind};
use torngat_local::client::{Client, ClientError};
use torngat_local::message::{Certificate, Chain, Csr, Membership, Outcome, Report};
use torngat_store::NodeId;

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
    pub at: crate::Addresses,
    /// Child form (tests): it ends when its standard input closes, the agent that started it
    /// gone.
    pub with_parent: bool,
}

/// Refused as root: the controller program runs as its own user (N1).
pub(crate) fn refuse_root() -> Res<()> {
    refuse_root_as(rustix::process::geteuid())
}

/// [`refuse_root`] for the effective user `uid`.
fn refuse_root_as(uid: rustix::process::Uid) -> Res<()> {
    if uid.is_root() {
        return Err(
            "the controller program never runs as root: its unit runs it as the user \
             torngat-controller"
                .into(),
        );
    }
    Ok(())
}

/// Ends the process once standard input closes: in the child form, the agent that started it is
/// gone (its end of the pipe closed with it).
fn exit_with_parent() {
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

/// Connects to the agent's socket at `path` and says `hello`, waiting for the socket while it is
/// not there or refuses (logged once). A refusal of this protocol ends the program, to be started
/// again from the executable on disk.
async fn hello(path: &Path, ca: Option<Certificate>) -> Res<(Client, Option<Membership>)> {
    let mut logged = false;
    loop {
        let tried = async {
            let mut c = Client::connect(path, ca.clone()).await?;
            let m = c.hello(release()).await?;
            Ok::<_, ClientError>((c, m))
        };
        match tried.await {
            Ok(r) => return Ok(r),
            Err(ClientError::Protocol(why)) => {
                return Err(format!(
                    "the agent speaks another protocol ({why}): this program ends, to be \
                     started again from the executable on disk"
                )
                .into());
            }
            Err(ClientError::CaChanged) => return Err(ClientError::CaChanged.into()),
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

/// The program's connections to the agent, for the membership it started with: connected again
/// (with a `hello` first) after any failure; a `hello` that names another membership than its
/// first ends the program with a failure, which its unit (or the agent) starts again for the new
/// one.
pub(crate) struct Agent {
    path: PathBuf,
    /// The CA of its first `hello`, pinned for this run.
    ca: Certificate,
    ca_pem: String,
    started: Started,
    /// For the relays.
    conn: tokio::sync::Mutex<Option<Client>>,
    /// For the reports alone: a relay that waits on the leader never holds a report back (the
    /// agent forgets a report after 30 s).
    reports: tokio::sync::Mutex<Option<Client>>,
}

/// What the first `hello` said of the membership, which every later one must say again: its
/// section (the first leader it names, `bootstrap`, aside: the agent removes it once the store
/// knows a voter) and whether it runs the controller's services.
#[derive(Debug, Clone, PartialEq)]
struct Started {
    id: NodeId,
    cluster: String,
    kind: MemberKind,
    address: Option<std::net::SocketAddr>,
    services: bool,
}

impl Started {
    fn of(m: &Membership, section: &MemberConfig) -> Self {
        Self {
            id: section.id,
            cluster: section.cluster.clone(),
            kind: section.kind,
            address: section.address,
            services: m.services,
        }
    }

    /// Why a later `hello`'s answer `m` is not this membership, if it is not (the agent wrote
    /// another section, ended it, or switched the node's role, and its restart of the program was
    /// cut short).
    fn changed(&self, m: Option<Membership>) -> Option<String> {
        let now = current(m).map(|(m, s)| Self::of(&m, &s));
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

    fn new(path: &Path, client: Client, m: &Membership, section: &MemberConfig) -> Self {
        Self {
            path: path.to_path_buf(),
            ca: m.ca.clone(),
            ca_pem: m.ca.as_str().to_owned(),
            started: Started::of(m, section),
            conn: tokio::sync::Mutex::new(Some(client)),
            reports: tokio::sync::Mutex::new(None),
        }
    }

    /// The cluster CA's certificate (PEM) the agent named at the start.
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
pub(crate) struct Reports(Arc<(std::sync::Mutex<Report>, tokio::sync::Notify)>);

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

    /// Member `id`'s store knows a voter.
    pub(crate) fn voters_known(&self, id: NodeId) {
        self.update(|r| r.voters_known = Some(id));
    }

    /// Member `id` (a controller) answers `left` to a controller recovered alone: reported at once,
    /// and taken only once the agent wrote the node's leave (it answers the report then). Only
    /// then is it in the reports sent again ([`report`]): a refusal leaves it out, and the answer
    /// is asked again.
    pub(crate) async fn left(&self, agent: &Agent, id: NodeId) -> Res<()> {
        let mut r = self.now();
        r.left = Some(id);
        agent.report(r).await?;
        self.update(|r| r.left = Some(id));
        Ok(())
    }
}

/// What the reports say of the leave guard: of member `id`, a voter when `votes`.
pub(crate) struct LeaveGuard {
    pub guard: meeting::Guard,
    pub id: NodeId,
    pub votes: bool,
}

/// Sends `reports` to the agent whenever they change, and every [`REPORT_AGAIN`], with whether
/// the leave guard allows its member's end now; for ever. A failure is logged once until a report
/// goes through.
pub(crate) async fn report(agent: Arc<Agent>, reports: Reports, leave: LeaveGuard) {
    let mut last: Option<(Report, tokio::time::Instant)> = None;
    let mut failing = false;
    loop {
        let mut r = reports.now();
        r.leave_allowed = member::Allows::allows(&leave.guard, leave.id, leave.votes)
            .ok()
            .map(|()| leave.id);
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
    let _running = crate::hold_state(&a.data)?;
    // A recovery cut short refuses before anything else, the agent not asked (a controller that
    // stood down is told apart below, once the agent named its membership).
    crate::recover::refuse_if_cut_short(&a.data)?;
    let (client, m) = hello(&a.socket, None).await?;
    let Some((m, section)) = current(m) else {
        tracing::info!("this node holds no membership: the controller program has nothing to run");
        return Ok(());
    };
    let agent = Arc::new(Agent::new(&a.socket, client, &m, &section));
    let reports = Reports::default();
    let node = m.node.clone();
    if m.services {
        if section.kind != MemberKind::Controller {
            return Err(
                "the agent gives the controller's role to a member that is not a \
                        controller's: refused"
                    .into(),
            );
        }
        if let Some(leader) = crate::recover::at_start(&a.data, Some(&section))? {
            return crate::run_void(a.data, section.id, agent, reports, a.at.control, leader).await;
        }
        return crate::run_controller(a.data, node, section, agent, reports, a.at).await;
    }
    crate::recover::at_start(&a.data, None)?;
    standby(a.data, node, section, agent, reports, &m.ca).await
}

/// A member that does not vote, in the controller program: its report to the agent, and its store
/// and listener ([`standby_loop`]) until a stop signal or a fault of its store.
async fn standby(
    data: PathBuf,
    node: Name,
    m: MemberConfig,
    agent: Arc<Agent>,
    reports: Reports,
    ca: &Certificate,
) -> Res<()> {
    let guard = meeting::Guard::new(tokio::time::Instant::now(), meeting::Timing::DEFAULT);
    tokio::spawn(report(
        agent.clone(),
        reports.clone(),
        LeaveGuard {
            guard: guard.clone(),
            id: m.id,
            votes: false,
        },
    ));
    let ctx = member::StandbyCtx {
        data: data.clone(),
        ca_der: ca.der(),
        issuer: {
            let (agent, data) = (agent.clone(), data.clone());
            Box::new(move |id| member::Issuer::Agent(agent.clone(), data.clone(), node.clone(), id))
        },
        promotion: Some(agent),
        reports,
        failed_starts: Arc::default(),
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
/// `data` (its store, member certificates, and the keys a leader needs; its member key too with
/// `remove_key`, as a standby's leave did), as `run` did at its start on a plain node: only once the agent says the node holds no membership
/// and not the controller's role. A void recovery state of an ended membership is removed; a
/// recovery cut short refuses.
pub(crate) async fn wipe(data: PathBuf, socket: PathBuf, remove_key: bool) -> Res<()> {
    refuse_root()?;
    crate::private_dir(&data)?;
    let _running = crate::hold_state(&data)?;
    crate::recover::refuse_if_cut_short(&data)?;
    let (_client, m) = hello(&socket, None).await?;
    if let Some(m) = &m
        && (m.member.is_some() || m.services)
    {
        return Err(
            "the node holds a membership or the controller's role: nothing is wiped".into(),
        );
    }
    crate::recover::at_start(&data, None)?;
    if remove_key {
        member::wipe_all(&data)?;
    } else {
        member::wipe(&data)?;
    }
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
            "pub(crate) async fn wipe(data: PathBuf, socket: PathBuf, remove_key: bool) -> Res<()>",
        ] {
            let at = code.find(start).expect(start) + start.len();
            let body = code[at..].trim_start().strip_prefix('\u{7b}').expect(start);
            assert!(body.trim_start().starts_with("refuse_root()?;"), "{start}");
        }
    }

    /// An agent that answers `hello` with `membership` and refuses everything else, counting
    /// the `hello`s.
    pub(crate) struct Fake {
        membership: Option<Membership>,
        hellos: std::sync::atomic::AtomicUsize,
        /// `node_chain`, and a report that says `left`, answer only after an hour.
        slow: bool,
        reports: std::sync::atomic::AtomicUsize,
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
            node: Default::default(),
            node_csrs: Default::default(),
        });
        tokio::spawn(server.serve(fake.clone(), std::future::pending()));
        let none: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let args = Args {
            data: dir.join("c"),
            socket,
            at: crate::Addresses {
                api: none,
                api_tls: none,
                control: none,
                join: none,
            },
            with_parent: false,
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

    /// The wipe empties the controller's directory (the member key kept or not, as asked) only
    /// when the agent says the node holds no member section and is not to run the controller's
    /// services: the check on the node's role, `node.json`, which the program cannot read.
    #[tokio::test]
    async fn the_wipe_empties_the_directory_only_when_the_agent_says_no_membership() {
        let key = |d: &Path| crate::member_key::path(d);
        let fill = |d: &Path| {
            crate::private_dir(d).unwrap();
            std::fs::create_dir_all(d.join("store/log")).unwrap();
            std::fs::create_dir_all(key(d).parent().unwrap()).unwrap();
            std::fs::write(key(d), b"key").unwrap();
        };
        for (member, services) in [(true, false), (false, true)] {
            let dir = tempfile::tempdir().unwrap();
            let (args, _) = against_fake(dir.path(), Some(held(member, services))).await;
            fill(&args.data);
            let e = wipe(args.data.clone(), args.socket, true)
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains("nothing is wiped"), "{e}");
            assert!(args.data.join("store/log").exists() && key(&args.data).exists());
        }
        for (said, remove_key) in [(None, false), (Some(held(false, false)), true)] {
            let dir = tempfile::tempdir().unwrap();
            let (args, _) = against_fake(dir.path(), said).await;
            fill(&args.data);
            wipe(args.data.clone(), args.socket, remove_key)
                .await
                .unwrap();
            assert!(!args.data.join("store").exists());
            assert_eq!(key(&args.data).exists(), !remove_key);
        }
    }

    /// A later `hello` must name the membership of the first, but for the first leader named
    /// (`bootstrap`, which the agent removes): another section, other services (a switch whose
    /// restart was cut short), or none end the program.
    #[test]
    fn a_later_hello_must_name_the_first_membership() {
        let first = held(true, false);
        let (m, s) = current(Some(first.clone())).unwrap();
        let started = Started::of(&m, &s);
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
        Arc::new(Agent::new(&args.socket, client, &m, &section))
    }

    /// A relay that waits on the agent (here an hour) holds no report back: reports have a
    /// connection of their own, so the agent never takes the program for gone while it relays.
    #[tokio::test]
    async fn a_relay_that_waits_holds_no_report_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut slow = held(true, false);
        slow.node = Name::new("slow").unwrap();
        let (args, fake) = against_fake(dir.path(), Some(slow)).await;
        let (client, m) = hello(&args.socket, None).await.unwrap();
        let (m, section) = current(m).unwrap();
        let agent = Arc::new(Agent::new(&args.socket, client, &m, &section));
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
        let sending = tokio::spawn({
            let reports = reports.clone();
            async move { reports.left(&agent, 5).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!sending.is_finished());
        assert_eq!(reports.now().left, None, "carried before the agent took it");
        sending.abort();
    }

    /// N1: its units run it as its own user, never root, with no capabilities, without access to
    /// the node's state directory, and nothing enables them (the agent starts them).
    #[test]
    fn its_units_run_it_as_its_own_user_without_the_node_s_state() {
        for unit in [
            include_str!(
                "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller.service"
            ),
            include_str!(
                "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-wipe@.service"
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
                "UMask=0077",
                "LimitCORE=0",
            ] {
                assert!(lines.contains(&want), "{want}");
            }
            let hidden = lines
                .iter()
                .find_map(|l| l.strip_prefix("InaccessiblePaths="))
                .unwrap();
            assert!(hidden.split_whitespace().any(|p| p == "-/var/lib/torngat"));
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
