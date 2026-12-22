//! The serving program (#144 S2-6e): `torngatd serve`, run by `torngat-controller-serve.service`
//! as the user `torngat-serving`, never as root. It is what clients and nodes reach of a
//! controller: the API's two listeners, the control endpoint and the join endpoint. It holds the
//! private keys of its two server certificates and image uploads, in a directory of its own, and
//! reaches the store, and the operations that need the cluster's keys, only through its controller
//! program's sockets (`crate::seam_sockets`, `torngat_seam::client`), which check each call. It
//! holds no store file, no Raft state and neither of the cluster's two private keys.
//!
//! - **It lives as long as one run of its controller program** (owner's decision Q519 a). Until
//!   that program answered its first `Describe` it opens nothing but its directory's lock: no
//!   port, no file ([`connect`]). It ends, with a failure its unit starts again, on a fault of a
//!   client ([`torngat_seam::client::Fault`]: another run, another store, another release, nobody
//!   listening), and when any of its tasks ends: never half alive. A stall of the same run (a
//!   connection cut and made again) does not end it.
//! - **In mode services** ([`services`]): its two server certificates, asked through
//!   `Server.Certificate` for keys it makes and keeps ([`crate::certs`]); the clean-up of
//!   uploads; the four listeners; the boot proof's relay over its links; then it says that it
//!   serves (`Serving.State`), on which its controller program opens the desk of the keys and
//!   reports that this node runs the controller's services (Q521 a).
//! - **The leader's passes** run here on the scheduling socket until S2-8 (Q520 c): started only
//!   once the control endpoint accepts, and reading liveness through [`HeardThrough`], so that
//!   no node is called offline for heartbeats this program could not take.
//! - **In mode no services** ([`without_services`]): the API of a member without the controller's
//!   services ([`crate::standby_api`]), nothing else.
//!
//! What it knows of the members comes from their records, read behind the leader
//! ([`Members`]).

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use torngat_apiserver::{AppState, Listener, Runs, ServeError, serve_tls_until};
use torngat_controller::{CertSlot, Heard, Liveness, STOP_GRACE, Sched, Serving, Stop};
use torngat_members::leader::{Current, Leader};
use torngat_pki::ServerRole;
use torngat_seam::client::{Client, Config, ConnectError, Ended, Fault};
use torngat_seam::{Caller, Mode, Seam};
use torngat_store::{NodeId, StoreError};
use uuid::Uuid;

use crate::seam_sockets::{SCHEDULE, SEAM_DIR, SERVE, SERVING_USER};
use crate::standby_api::{At, Certs, Failure, Files, LISTEN_RETRY};
use crate::{Addresses, Res, certs, standby_api};

/// How long its stop may take before it ends anyway: the API's listeners and the control and join
/// endpoints give their requests in progress `STOP_GRACE` (1 s), at the same time. Its unit's `TimeoutStopSec=` is past it and, with the
/// controller program's own stop, within the agent's (`the_stop_fits_in_the_units_stop_timeout`).
pub(crate) const STOP_LIMIT: Duration = Duration::from_secs(5);

/// The least and the most time between two attempts to reach the controller program's socket.
const WAIT: (Duration, Duration) = (Duration::from_millis(200), Duration::from_secs(1));
/// How often it says that it waits for its controller program.
const WAIT_SAID_EVERY: Duration = Duration::from_secs(60);
/// The wait before a relay or a state call that ended without a fault is opened again.
const REOPEN: Duration = Duration::from_secs(1);
/// How long its start waits for the first read of the member records.
const FIRST_READ: Duration = Duration::from_secs(5);
/// The wait before the member records are read again after a read that failed.
const READ_AGAIN: Duration = Duration::from_secs(1);
/// A round of the scheduling loops.
const ROUND: Duration = Duration::from_millis(500);

/// The API's key and chain, and the control and join endpoints', in its directory.
pub(crate) const TLS_DIR: &str = "tls";
/// Image uploads, until their node has them.
pub(crate) const UPLOADS_DIR: &str = "uploads";

/// What a second serving program on the same directory is told.
pub(crate) const BUSY: &str = "a serving program is running on this state directory (stop it first: \
                    `systemctl stop torngat-controller-serve`)";

/// `torngatd serve`'s arguments.
pub(crate) struct Args {
    /// Its state directory.
    pub data: PathBuf,
    pub at: Addresses,
    /// Child form (tests): it ends when its standard input closes, the agent that started it
    /// gone.
    pub with_parent: bool,
    /// Child form: the directory its controller program binds its sockets in (`--seam-dir`), run
    /// by its own user. `None`: a node.
    pub seam_dir: Option<PathBuf>,
}

/// Its controller program's two sockets, and the user that program must be.
struct Sockets {
    dir: PathBuf,
    server_uid: u32,
}

impl Sockets {
    /// On a node ([`SEAM_DIR`]) the controller program is the user `torngat-controller`; in the
    /// child form (`test`), this program's own.
    fn of(test: Option<PathBuf>) -> Res<Self> {
        if let Some(dir) = test {
            return Ok(Self {
                dir,
                server_uid: rustix::process::geteuid().as_raw(),
            });
        }
        let user = crate::agent_side::CONTROLLER_USER;
        let passwd = std::fs::read_to_string("/etc/passwd")?;
        let (server_uid, _) = crate::agent_side::user_ids(&passwd, user)
            .ok_or_else(|| format!("the user {user} is missing (the base image makes it)"))?;
        Ok(Self {
            dir: SEAM_DIR.into(),
            server_uid,
        })
    }

    /// The socket in directory `which`, for a client that is `caller`.
    fn config(&self, which: &str, caller: Caller) -> Config {
        Config {
            path: self.dir.join(which).join(torngat_seam::server::SOCKET_NAME),
            server_uid: self.server_uid,
            caller,
        }
    }
}

/// Makes the process not dumpable, then refuses root, as the controller program does
/// ([`crate::program::refuse_root`]).
fn refuse_root() -> Res<()> {
    crate::program::not_dumpable("serving")?;
    crate::program::never_root(rustix::process::geteuid(), "serving", SERVING_USER)
}

/// `torngatd serve`.
pub(crate) async fn serve(a: Args) -> Res<()> {
    refuse_root()?;
    if a.with_parent {
        crate::program::exit_with_parent();
    }
    // Made by systemd (`StateDirectory=`, 0700) on a node; by itself in the child form.
    crate::private_dir(&a.data)?;
    let _running = crate::hold(&a.data, BUSY)?;
    let stop = crate::stop_signal();
    tokio::pin!(stop);
    let started = tokio::select! {
        r = start(a) => r,
        () = &mut stop => {
            tracing::info!("shutting down");
            crate::exit_now(Ok(()))
        }
    };
    let mut running = match started {
        Ok(r) => r,
        Err(e) => crate::exit_now(Err(e)),
    };
    let result = tokio::select! {
        why = running.ended() => {
            tracing::error!(error = %why, "the serving program ends (its unit starts it again)");
            Err(why.into())
        }
        () = &mut stop => {
            tracing::info!("shutting down");
            Ok(())
        }
    };
    if tokio::time::timeout(STOP_LIMIT, running.stop())
        .await
        .is_err()
    {
        tracing::warn!(limit = ?STOP_LIMIT, "the stop took too long: ending at once");
    }
    crate::exit_now(result)
}

/// Waits for its controller program, then starts what that program's run is for.
pub(crate) async fn start(a: Args) -> Res<Running> {
    let sockets = Sockets::of(a.seam_dir)?;
    let client = connect(&sockets).await?;
    let mode = client.mode();
    let running = match mode {
        Mode::Services => services(&a.data, a.at, &sockets, client).await?,
        Mode::NoServices => without_services(&a.data, a.at, client)?,
    };
    tracing::info!(?mode, api = %a.at.api, api_tls = %a.at.api_tls, "torngatd serving");
    Ok(running)
}

/// The client of the serving socket, waited for as long as its controller program does not
/// answer (it is not started, or its own start waits): said once a minute. An error is a fault.
async fn connect(sockets: &Sockets) -> Res<Client> {
    let mut wait = WAIT.0;
    let mut said: Option<Instant> = None;
    loop {
        match Client::connect(sockets.config(SERVE, Caller::Serving)).await {
            Ok(client) => return Ok(client),
            Err(ConnectError::Fault(f)) => return Err(f.into()),
            Err(ConnectError::Unavailable(why)) => {
                if said.is_none_or(|at| at.elapsed() >= WAIT_SAID_EVERY) {
                    tracing::info!(reason = %why,
                        "waiting for the controller program: nothing is served until it answers");
                    said = Some(Instant::now());
                }
            }
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(WAIT.1);
    }
}

/// The serving program's tasks: each gives why it ended.
pub(crate) struct Running {
    /// The listeners, which a stop waits for.
    listeners: JoinSet<String>,
    /// The others, which end with the process.
    tasks: JoinSet<String>,
    stop: tokio::sync::watch::Sender<bool>,
}

impl Running {
    /// Why the first of its tasks ended.
    pub(crate) async fn ended(&mut self) -> String {
        let ended = tokio::select! {
            Some(r) = self.listeners.join_next() => r,
            Some(r) = self.tasks.join_next() => r,
            else => return "nothing to run".into(),
        };
        ended.unwrap_or_else(|e| format!("a task stopped: {e}"))
    }

    /// Closes the listeners at once, with `STOP_GRACE` for the requests and calls in progress and
    /// for the connections accepted before ([`Stop`]), and waits for them.
    pub(crate) async fn stop(mut self) {
        let _ = self.stop.send(true);
        while self.listeners.join_next().await.is_some() {}
    }
}

/// Once `client` met a fault: what it is.
async fn fault(client: Client) -> String {
    let mut faulted = client.faulted();
    match faulted.wait_for(Option::is_some).await.as_deref() {
        Ok(Some(f)) => f.to_string(),
        _ => Fault::NoServer.to_string(),
    }
}

/// Keeps a call of `what` open, opened again after [`REOPEN`] when its connection was lost (a
/// stall of the same run; its client's fault ends the program otherwise): why it is not, once a
/// newer serving program's call took its place.
async fn kept_open<F>(what: &str, open: impl Fn() -> F) -> String
where
    F: Future<Output = Result<Ended, StoreError>>,
{
    while !matches!(open().await, Ok(Ended::Replaced)) {
        tokio::time::sleep(REOPEN).await;
    }
    format!("another serving program took {what}")
}

/// Mode services: everything a controller serves, on `client`'s store. An error is why it could
/// not start.
async fn services(data: &Path, at: Addresses, sockets: &Sockets, client: Client) -> Res<Running> {
    let ca_pem = client.ca_certificate_pem().to_owned();
    let ca_der = certs::leaf(ca_pem.as_bytes())?;
    let seam = Seam::connected(client.clone());
    let tls = data.join(TLS_DIR);
    crate::private_dir(&tls)?;
    certs::drop_other_clusters(&tls, &ca_der)?;
    let uploads = uploads(data).await?;

    let members = Members::default();
    if let Err(e) = members.read(&client, FIRST_READ).await {
        tracing::warn!(error = %e,
            "cannot read the member records yet: until they are read, joins are served here, \
             passed on to no leader (the listeners' addresses are not checked against this \
             member's)");
    }
    let own = members.own_address(&client);
    if let Some(warning) = crate::api_tls_warning(at.api_tls, own) {
        tracing::warn!(api_tls = %at.api_tls, "{warning}");
    }
    if let Some(warning) = crate::join_warning(at.join, own) {
        tracing::warn!(join = %at.join, "{warning}");
    }

    let leader = Leader::new(client.clone(), client.records());
    let serving = Serving::new(seam.clone())
        .with_leader(leader)
        .with_cluster(client.cluster())
        .with_uploads(uploads.clone());
    serving.current.read_from(Arc::new(client.clone()));

    // Renewed first if due (or expired); a missing pair is made, and a key without its
    // certificate gets one; a certificate without its key or a bad file stops the start: the API
    // has no plain HTTP to fall back to.
    let now = time::OffsetDateTime::now_utc();
    let asker = certs::Asker::on_handle(seam.clone(), ca_der.clone());
    for role in [ServerRole::Controller, ServerRole::Api] {
        certs::finish(&tls, role, &asker, now).await?;
    }
    let cert = certs::ServerCert::load_or_issue(&tls, ServerRole::Controller, &asker, now).await?;
    let slot = cert.slot()?;
    let api_cert = certs::ServerCert::load_or_issue(&tls, ServerRole::Api, &asker, now).await?;
    let api_slot = api_cert.slot()?;

    // The leader's passes, on the scheduling socket: made here for the state the API shows,
    // started below.
    let scheduling = Client::connect(sockets.config(SCHEDULE, Caller::Scheduling)).await?;
    let heard = HeardThrough {
        live: serving.live.clone(),
        client: client.clone(),
    };
    let sched = Sched::new(Seam::connected(scheduling.clone()), Arc::new(heard))
        .with_placement_hold(torngat_controller::PLACEMENT_HOLD);

    let state = AppState {
        consoles: consoles(serving.links.clone()),
        leader: serving.leader.clone(),
        current: serving.current.clone(),
        scheduler: sched.status(),
        uploads: Some(uploads.clone()),
        seam: seam.clone(),
        admin_keys: torngat_apiserver::admin_keys::KeyCache::new()?,
        ca_hash: torngat_pki::CaHash::of(&ca_der),
        cluster: client.cluster(),
        backup: torngat_apiserver::Backup::through(seam.clone()),
        runs: Runs::Services,
    };
    let (stop, stopped) = Stop::new();
    let api = api_listeners((at.api, at.api_tls), &api_slot, &state, &stopped)?;
    let control = torngat_controller::tls::listen(at.control, torngat_controller::CONTROL_BACKLOG)?;
    let join =
        torngat_controller::tls::listen(at.join, torngat_controller::join_service::JOIN_BACKLOG)?;

    let mut listeners = JoinSet::new();
    let mut tasks = JoinSet::new();
    listeners.spawn(async move { format!("API stopped: {:?}", api.await) });
    let endpoint = torngat_controller::serve(
        serving.clone(),
        control,
        torngat_controller::TlsConfig {
            cert: slot.clone(),
            client_ca_pem: ca_pem.into_bytes(),
        },
        stopped.clone(),
    );
    listeners.spawn(async move { format!("control endpoint stopped: {:?}", endpoint.await) });
    // While this controller does not lead, join connections are passed on to the leader's join
    // endpoint, from this controller's peer address. One from a member is served here, never
    // passed on again.
    let (known, ours, asked) = (members.clone(), members.clone(), client.clone());
    let pass = torngat_controller::join_pass::JoinPass::new(
        serving.leader.clone(),
        Arc::new(move |ip| known.is_member(ip)),
    )
    .from(move || ours.own_address(&asked).map(|a| a.ip()));
    let joins = torngat_controller::JoinService::new(seam);
    let endpoint = torngat_controller::serve_join(joins, join, slot.clone(), Some(pass), stopped);
    listeners.spawn(async move { format!("join endpoint stopped: {:?}", endpoint.await) });

    tasks.spawn(fault(client.clone()));
    tasks.spawn(fault(scheduling));
    tasks.spawn(follow(client.clone(), serving.current.clone(), members));
    let renewer = certs::Renewer {
        cert,
        slot,
        api: (api_cert, api_slot),
        dir: tls,
        asker,
    };
    tasks.spawn(async move {
        renewer.run().await;
        "certificate renewal stopped".into()
    });
    // Its own uploads, whether it leads or not (#443).
    let swept = serving.clone();
    tasks.spawn(async move {
        let every = torngat_controller::uploads::UPLOADS_EVERY;
        torngat_controller::uploads::run(swept, uploads, every).await;
        "upload clean-up stopped".into()
    });
    let (asked, links) = (client.clone(), Arc::new(serving.links));
    tasks.spawn(async move {
        kept_open("the boot proof's relay", || {
            asked.serve_relay(links.clone())
        })
        .await
    });
    // Only now, with the four listeners open.
    let (serves, said) = tokio::sync::watch::channel(true);
    tasks.spawn(async move {
        let _serves = serves;
        kept_open("the state", || client.report_serving(said.clone())).await
    });
    // The control endpoint accepts: a node that is up can be heard from now on.
    tasks.spawn(async move {
        sched.run(ROUND).await;
        "scheduler stopped".into()
    });
    Ok(Running {
        listeners,
        tasks,
        stop,
    })
}

/// This program's uploads, once the temporary files a request left when it ended in the middle of
/// one are gone (#443, Q378 a): called before any listener serves, so no request is under way.
async fn uploads(data: &Path) -> Res<torngat_uploads::Uploads> {
    let dir = data.join(UPLOADS_DIR);
    crate::private_dir(&dir)?;
    let uploads = torngat_uploads::Uploads::new(dir);
    match uploads.remove_temporary().await {
        Ok(swept) => {
            if swept.removed > 0 {
                tracing::info!(count = swept.removed, "temporary upload files removed");
            }
            for (image, e) in &swept.failed {
                tracing::warn!(%image, error = %e, "cannot remove a temporary upload file");
            }
        }
        Err(e) => tracing::warn!(error = %e, "cannot remove temporary upload files"),
    }
    Ok(uploads)
}

/// Mode no services: the API of a member that does not run the controller's services
/// ([`crate::standby_api`]), which sends the administrator to the leader. It opens neither the
/// control nor the join endpoint and never says that it serves.
fn without_services(data: &Path, at: Addresses, client: Client) -> Res<Running> {
    let ca_der = certs::leaf(client.ca_certificate_pem().as_bytes())?;
    let tls = data.join(TLS_DIR);
    crate::private_dir(&tls)?;
    certs::drop_other_clusters(&tls, &ca_der)?;
    let seam = Seam::connected(client.clone());
    let current = Current::new(client.clone());
    current.read_from(Arc::new(client.clone()));
    let state = AppState {
        seam: seam.clone(),
        admin_keys: torngat_apiserver::admin_keys::KeyCache::new()?,
        ca_hash: torngat_pki::CaHash::of(&ca_der),
        cluster: client.cluster(),
        backup: torngat_apiserver::Backup::new(|| async {
            Err(torngat_apiserver::ApiError::Unavailable)
        }),
        uploads: None,
        consoles: torngat_apiserver::Consoles::new(
            |_, _, _| async { Err(torngat_apiserver::ConsoleError::Unreachable) },
            |_, _, _| async { Err(torngat_apiserver::ConsoleError::Unreachable) },
        ),
        leader: Leader::new(client.clone(), client.records()),
        current: current.clone(),
        runs: Runs::NoServices,
        // No scheduler runs on a standby: `status.scheduler` is never shown here.
        scheduler: torngat_seam::SchedulerStatusHandle::default(),
    };
    let members = Members::default();
    let (slot, held) = tokio::sync::watch::channel(None);
    let (known, id) = (members.clone(), torngat_store::Leadership::id(&client));
    let asker = Certs {
        files: Files {
            dir: tls,
            ca_der: ca_der.clone(),
        },
        ask: Arc::new(move |csr| {
            let seam = seam.clone();
            Box::pin(async move {
                let answer = seam.server_certificate(ServerRole::Api, csr).await;
                answer.map(|c| c.chain_pem).map_err(Failure::from)
            })
        }),
        learns: Arc::new(move || known.learns(id)),
        slot,
    };
    let at = At {
        loopback: at.api,
        network: at.api_tls,
        retry: LISTEN_RETRY,
    };
    let (stop, stopped) = Stop::new();
    let mut listeners = JoinSet::new();
    listeners.spawn(async move {
        standby_api::serve(at, state, held, stopped).await;
        "API stopped".into()
    });
    let mut tasks = JoinSet::new();
    tasks.spawn(fault(client.clone()));
    tasks.spawn(follow(client, current, members));
    tasks.spawn(async move {
        asker.run().await;
        "certificate renewal stopped".into()
    });
    Ok(Running {
        listeners,
        tasks,
        stop,
    })
}

/// Follows the leader for as long as the program runs: a read index of it each second while this
/// member does not lead, for `Current`'s follower half (#144 8d, Q91 a), and the member records.
async fn follow(client: Client, current: Current, members: Members) -> String {
    let every = torngat_members::leader::FOLLOW_EVERY;
    tokio::select! {
        () = torngat_members::leader::follow_leader(current, every) => {}
        () = members.follow(client) => {}
    }
    "following the leader stopped".into()
}

/// The liveness table as the scheduling loops read it: nothing is heard while this program has no
/// connection to its controller program, since it can then admit no heartbeat. After such a gap
/// it has listened since the connection made after it ([`Client::connected_since`]), so a lead
/// that stood through the gap finds a later opening and calls no node offline for it.
#[derive(Debug)]
struct HeardThrough {
    live: Liveness,
    client: Client,
}

impl Heard for HeardThrough {
    fn is_live(&self, node: Uuid) -> bool {
        self.live.is_live(node)
    }

    fn last_heard(&self, node: Uuid) -> Option<Instant> {
        self.live.last_heard(node)
    }

    fn since(&self) -> Option<Instant> {
        torngat_controller::listening_since(self.live.since(), self.client.connected_since())
    }
}

/// The members of the store as their records say, read behind the leader through the client and
/// kept by a watch ([`Members::follow`]). Nothing is known until the first read, nor after one
/// that failed until the next.
#[derive(Clone, Default)]
pub(crate) struct Members(Arc<RwLock<Option<torngat_members::Members>>>);

impl Members {
    pub(crate) fn set(&self, members: Option<torngat_members::Members>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = members;
    }

    /// What `f` gives of the records, or `unknown` while they are not known.
    fn of<T>(&self, unknown: T, f: impl FnOnce(&torngat_members::Members) -> T) -> T {
        let members = self.0.read().unwrap_or_else(PoisonError::into_inner);
        members.as_ref().map_or(unknown, f)
    }

    /// Reads them, within `within`.
    async fn read(&self, client: &Client, within: Duration) -> Res<()> {
        let deadline = tokio::time::Instant::now() + within;
        let read = async {
            let prefix = torngat_members::records_prefix()?;
            let seam = Seam::connected(client.clone());
            let read = seam.read_behind_leader(client, vec![prefix], deadline);
            let (rows, _) = tokio::time::timeout_at(deadline, read).await??;
            Res::Ok(torngat_members::Members::from_rows(rows))
        };
        let read = read.await;
        self.set(read.as_ref().ok().cloned());
        read.map(|_| ())
    }

    /// Keeps them read, for ever: at each change of a record, and again after a failure. A watch
    /// is opened before each read, so that no change between the two is missed.
    async fn follow(self, client: Client) {
        let seam = Seam::connected(client.clone());
        loop {
            let followed = async {
                let mut watch = seam
                    .watch_any(vec![torngat_members::records_prefix()?])
                    .await?;
                loop {
                    self.read(&client, torngat_store::READ_TIMEOUT).await?;
                    watch.next_group().await?;
                }
                #[allow(unreachable_code)]
                Res::Ok(())
            };
            if let Err(e) = followed.await {
                tracing::debug!(error = %e, "the member records are read again");
            }
            tokio::time::sleep(READ_AGAIN).await;
        }
    }

    /// The peer address of `client`'s member, if its record has one.
    fn own_address(&self, client: &Client) -> Option<SocketAddr> {
        let id = torngat_store::Leadership::id(client);
        self.of(None, |m| {
            let (_, r) = m.records().find(|(i, r)| *i == id && r.is_current())?;
            r.address
        })
    }

    /// Whether `ip` is a current member's peer address. While they are not known, every address
    /// is taken for one: a join is then served here and passed on to nobody, so that a failure
    /// cannot send one round.
    fn is_member(&self, ip: IpAddr) -> bool {
        self.of(true, |m| {
            m.records()
                .filter(|(_, r)| r.is_current())
                .filter_map(|(_, r)| r.address)
                .any(|a| a.ip().to_canonical() == ip)
        })
    }

    /// Whether member `id`'s record learns (`learner` or `ready`): the leader issues an API
    /// certificate only then (Q69 b). No while they are not known.
    pub(crate) fn learns(&self, id: NodeId) -> bool {
        use torngat_api::node::MemberState::{Learner, Ready};
        self.of(false, |m| {
            m.records()
                .any(|(i, r)| i == id && matches!(r.state, Learner | Ready))
        })
    }
}

/// The API's two listeners, opened now at `loopback` and `network`, presenting `slot`, and the
/// router of `state` served on both once the future it gives runs: an error when one of them ends,
/// `Ok` after `stop`, once the requests under way are answered or `STOP_GRACE` later.
pub(crate) fn api_listeners(
    (loopback, network): (SocketAddr, SocketAddr),
    slot: &Arc<CertSlot>,
    state: &AppState,
    stop: &Stop,
) -> Res<impl Future<Output = Result<(), String>> + Send + 'static> {
    let open = |addr, which| api_listener(addr, slot.clone(), state.clone(), which, stop.clone());
    let local = open(loopback, Listener::Loopback)?;
    let network = open(network, Listener::Network)?;
    Ok(async move { tokio::try_join!(local, network).map(drop) })
}

/// One of the two: each with handshakes and connections of its own, so that a flood on the
/// network one does not hold back the loopback one.
fn api_listener(
    addr: SocketAddr,
    slot: Arc<CertSlot>,
    state: AppState,
    which: Listener,
    stop: Stop,
) -> Res<impl Future<Output = Result<(), String>> + Send + 'static> {
    let l = torngat_controller::tls::listen(addr, torngat_controller::tls::API_BACKLOG)
        .map_err(|e| format!("API on {addr}: {e}"))?;
    let conns = torngat_controller::tls::api_incoming(l, slot, stop.clone())?;
    Ok(async move {
        let over = stop.clone().handshakes_over();
        let served = serve_tls_until(conns, state, which, over, STOP_GRACE);
        match stop.clone().bound(served).await {
            // Its connections end with the stop, once its last handshake did.
            Err(ServeError::Stopped) if stop.is_requested() => Ok(()),
            r => r.map_err(|e| format!("API on {addr}: {e}")),
        }
    })
}

/// The API's consoles, reached through the nodes connected to this controller.
fn consoles(links: torngat_controller::links::Links) -> torngat_apiserver::Consoles {
    use torngat_apiserver::{ConsoleError, ConsoleSession};
    use torngat_controller::links::LinkError;
    fn error(node: &torngat_api::Name, e: LinkError) -> ConsoleError {
        match e {
            LinkError::NotConnected | LinkError::Busy | LinkError::NoAnswer => {
                ConsoleError::Unreachable
            }
            LinkError::Taken => ConsoleError::Taken,
            LinkError::Full => ConsoleError::Full,
            LinkError::NoConsole => ConsoleError::NoConsole,
            LinkError::Failed => ConsoleError::Failed(format!("node {node}: {e}")),
        }
    }
    let open_links = links.clone();
    torngat_apiserver::Consoles::new(
        move |node, uid, bytes| {
            let links = links.clone();
            async move {
                links
                    .console_output(node.uid, uid, bytes)
                    .await
                    .map_err(|e| error(&node.name, e))
            }
        },
        move |node, uid, write| {
            let links = open_links.clone();
            async move {
                let s = links
                    .open_console(node.uid, uid, write)
                    .await
                    .map_err(|e| error(&node.name, e))?;
                Ok(ConsoleSession {
                    input: s.input,
                    output: s.output,
                })
            }
        },
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// S6-N1 (#144 S2-6e): the serving program refuses to run as root, whatever starts it, before
    /// it opens anything, and makes itself not dumpable first (N7:
    /// `the_controller_program_makes_itself_not_dumpable` tests that call); any other user is let
    /// through.
    #[test]
    fn the_serving_program_never_runs_as_root() {
        let refused = |uid| crate::program::never_root(uid, "serving", SERVING_USER);
        let e = refused(rustix::process::Uid::ROOT).unwrap_err().to_string();
        assert!(e.contains("never runs as root"), "{e}");
        assert!(e.contains("torngat-serving"), "{e}");
        assert!(refused(rustix::process::Uid::from_raw(64_000)).is_ok());
        let code = include_str!("serve.rs");
        let code = code.split("#[cfg(test)]\nmod tests").next().unwrap();
        // What each does first. (Signatures without their opening brace: the source scans of other
        // tests count braces.)
        for (start, first) in [
            (
                "pub(crate) async fn serve(a: Args) -> Res<()>",
                "refuse_root()?;",
            ),
            (
                "\nfn refuse_root() -> Res<()>",
                "crate::program::not_dumpable(\"serving\")?;",
            ),
        ] {
            let at = code.find(start).expect(start) + start.len();
            let body = code[at..].trim_start().strip_prefix('\u{7b}').expect(start);
            assert!(body.trim_start().starts_with(first), "{start}");
        }
        // And the refusal is the program's own: it reads its user, and its error is its result.
        let call =
            "crate::program::never_root(rustix::process::geteuid(), \"serving\", SERVING_USER)\n";
        assert_eq!(code.matches(call).count(), 1);
    }

    /// #144 S2-6e: a serving program that lost its connection for a while under a standing lead has
    /// heard no node then, so its table counts as opened when the connection came back: a node not
    /// heard since is given the time a table just opened gives it, not called offline
    /// (`torngat_controller`'s reachability tests; the connection's instant:
    /// `a_client_is_connected_since_its_last_break`). Without a connection it is not open.
    #[test]
    fn the_liveness_table_is_open_only_through_a_connection() {
        let (then, later) = (Instant::now(), Instant::now() + Duration::from_secs(90));
        use torngat_controller::listening_since;
        assert_eq!(listening_since(Some(then), Some(later)), Some(later));
        assert_eq!(listening_since(Some(later), Some(then)), Some(later));
        assert_eq!(listening_since(Some(then), None), None);
        assert_eq!(listening_since(None, Some(then)), None);
        let code = include_str!("serve.rs");
        let code = code.split("#[cfg(test)]\nmod tests").next().unwrap();
        let of = "listening_since(self.live.since(), self.client.connected_since())";
        assert_eq!(code.matches(of).count(), 1);
    }

    /// The settings of a unit, comments left out.
    fn settings(unit: &str) -> Vec<(&str, &str)> {
        unit.lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once('='))
            .collect()
    }

    /// The values of `key` in `unit`, in order.
    fn values<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
        let found = settings(unit).into_iter().filter(|(k, _)| *k == key);
        found.map(|(_, v)| v).collect()
    }

    /// S6-N1 (#144 S2-6e): its unit runs it as its own user, with no capability and no root step,
    /// a directory of its own, and no access to the controller program's directory nor to the
    /// node's state; `/run` is read-only to it, the agent's socket hidden. Nothing enables it. Its
    /// sandbox is the controller program's, line by line, but for the two socket directories that
    /// program binds in and for what each hides.
    #[test]
    fn the_serving_unit_runs_it_as_its_own_user_without_the_controller_s_state() {
        let unit = include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-serve.service"
        );
        let controller = include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller.service"
        );
        assert!(
            !unit.lines().any(|l| l == "[Install]"),
            "enabled by nothing"
        );
        for (key, want) in [
            ("User", "torngat-serving"),
            ("Group", "torngat-serving"),
            ("StateDirectory", "torngat-controller-serve"),
            ("StateDirectoryMode", "0700"),
            ("CapabilityBoundingSet", ""),
            ("AmbientCapabilities", ""),
            ("NoNewPrivileges", "yes"),
            ("UMask", "0077"),
            ("LimitCORE", "0"),
            ("ProtectSystem", "strict"),
            ("ReadOnlyPaths", "/run"),
            // Its one command: no root step.
            ("ExecStart", "/usr/bin/torngatd serve"),
            // Restarted after each failure, never given up on.
            ("Restart", "on-failure"),
            ("RestartSec", "2s"),
            ("StartLimitIntervalSec", "0"),
        ] {
            assert_eq!(values(unit, key), [want], "{key}");
        }
        for (key, _) in settings(unit) {
            let other = key.starts_with("Exec") && key != "ExecStart";
            let widens = ["ReadWritePaths", "SupplementaryGroups", "EnvironmentFile"];
            assert!(!other && !widens.contains(&key), "{key}");
        }
        let hidden = |unit| -> std::collections::BTreeSet<&str> {
            let paths = values(unit, "InaccessiblePaths").into_iter();
            paths.flat_map(str::split_whitespace).collect()
        };
        let (its, controller_s) = (hidden(unit), hidden(controller));
        assert!(controller_s.is_subset(&its), "{controller_s:?}");
        for p in ["-/var/lib/torngat-controller", "-/run/torngat"] {
            assert!(its.contains(p), "{p}");
        }
        // From `UMask=` on, the sandbox.
        let sandbox = |unit| -> Vec<(&str, &str)> {
            settings(unit)
                .into_iter()
                .skip_while(|(k, _)| *k != "UMask")
                .filter(|(k, _)| !["ReadWritePaths", "InaccessiblePaths"].contains(k))
                .collect()
        };
        assert!(sandbox(unit).len() > 20);
        assert_eq!(sandbox(unit), sandbox(controller));
    }

    /// S6-N2 (#144 S2-6e): of this program's files, those of the controller program open a TCP
    /// listener in two places only: the peer listener (`member.rs`) and the endpoint of a
    /// controller that stood down (`run_void`, Q522 a); and none names the API's listeners, the
    /// control service or the join service, which are the serving program's (`serve.rs`,
    /// `standby_api.rs`). A scan of the source, so a signal.
    #[test]
    fn the_controller_program_listens_on_the_peer_port_and_its_sockets_only() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut dirs = vec![src.clone()];
        let mut found = Vec::new();
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                    continue;
                }
                let name = p.strip_prefix(&src).unwrap().display().to_string();
                if !name.ends_with(".rs")
                    || name.ends_with("tests.rs")
                    || ["serve.rs", "standby_api.rs"].contains(&name.as_str())
                {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap();
                let code = text.split("mod tests {").next().unwrap();
                for what in [
                    "TcpListener::bind(",
                    ".listen(",
                    "tls::listen(",
                    "serve_tls(",
                    "serve_join(",
                    "JoinService::new(",
                    "torngat_controller::serve(",
                    "api_listener(",
                ] {
                    let times = code.matches(what).count();
                    found.extend((0..times).map(|_| (name.clone(), what)));
                }
                if name == "main.rs" {
                    let at = code.find("\nasync fn run_void(").unwrap();
                    let end = at + code[at..].find("\n}\n").unwrap();
                    assert!(code[at..end].contains("tls::listen("));
                }
            }
        }
        found.sort_unstable();
        assert_eq!(
            found,
            [
                ("main.rs".to_owned(), "tls::listen("),
                ("member.rs".to_owned(), "TcpListener::bind("),
            ]
        );
    }
}
