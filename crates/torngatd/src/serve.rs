//! The serving program (#144 S2-6e): `torngatd serve`, run by `torngat-controller-serve.service`
//! as the user `torngat-serving`, never as root. It is what nodes and operators reach of a
//! controller: the operators' API, on two listeners, the control endpoint and the join endpoint
//! (and, for the programs beside it on its node, two local sockets). Customers' requests are the
//! customers' program's ([`crate::tenant`], #571): none is read here. It holds the private keys of its
//! two server certificates and the platform's image uploads, in a directory of its own, and reaches
//! the store, and the operations that need the cluster's keys, only through its controller program's
//! sockets (`crate::seam_sockets`, `torngat_seam::client`), which check each call. It
//! holds no store file, no Raft state and neither of the cluster's two private keys.
//!
//! - **It lives as long as one run of its controller program** (owner's decision Q519 a). Until
//!   that program answered its first `Describe` it opens nothing but its directory's lock: no
//!   port, no file ([`Reach::connect`]). It ends, with a failure its unit starts again, on a
//!   fault of its client ([`torngat_seam::client::Fault`]: another run, another store, another release, nobody
//!   listening), and when any of its tasks ends: never half alive. A stall of the same run (a
//!   connection cut and made again) does not end it.
//! - **In mode services** ([`services`]): its two server certificates, asked through
//!   `Server.Certificate` for keys it makes and keeps ([`crate::certs`]); the clean-up of
//!   uploads; the control and the join endpoint; the operators' API's two listeners, kept up beside
//!   them (#571, [`standby_api::serve`]); the boot attestation's
//!   relay over its links; then it says that it serves (`Serving.State`), on which its controller
//!   program opens the desk of the keys and reports that this node runs the controller's services
//!   (Q521 a).
//! - **No scheduling loop runs here**: the leader's passes are the scheduling program's
//!   ([`crate::schedule`], #144 S2-8c).
//! - **The liveness stream** (#144 S2-8b, [`torngat_seam::heard::Server`]) is served to that
//!   program in mode services, on a socket this program binds itself ([`bind_heard`]) once the
//!   control endpoint listens, from the table through [`HeardThrough`], so that no node is called
//!   offline for heartbeats this program could not take. It is one of this program's tasks: a
//!   start that cannot bind it fails, and once it ends the program ends. What the scheduling
//!   program says of its scheduler, or that there is none, is shown by the API
//!   ([`show_scheduler`]).
//! - **The consoles, for the customers' program** (#571, [`channel::consoles::Server`]): served on a
//!   socket this program binds beside the liveness stream's ([`bind_consoles`]), again while it
//!   cannot or once its server ended ([`keep_consoles`]). Which node an instance is on is read here.
//! - **Finished uploads of customers' projects** are asked of the customers' program, for the node that
//!   imports the image, and never read from this program's directory
//!   ([`local_channel::FinishedUploads`]).
//! - **In mode no services** ([`without_services`]): the operators' API of a member without the
//!   controller's services ([`crate::standby_api`]), nothing else.
//!
//! What it knows of the members comes from their records, read behind the leader
//! ([`Members`]).

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use torngat_api::node::{SchedulerRunState, SchedulerStatus};
use torngat_apiserver::load::Loads;
use torngat_apiserver::places::Places;
use torngat_apiserver::routes::Side;
use torngat_apiserver::{
    AppState, CustomersApi, Formulas, Listener, Runs, ServeError, serve_customers_until,
    serve_tls_until,
};
use torngat_controller::tls::{self, Clients, api_incoming_of};
use torngat_controller::{CertSlot, Liveness, STOP_GRACE, Serving, Stop, local_channel};
use torngat_members::leader::{Current, Leader, Leading};
use torngat_pki::ServerRole;
use torngat_seam::client::{Client, Ended};
use torngat_seam::{Caller, Mode, SchedulerStatusHandle, Seam, channel, heard};
use torngat_store::{NodeId, StoreError};
use uuid::Uuid;

use crate::seam_sockets::{
    Reach, SERVE, SERVING_USER, TENANT_UPLOADS, TENANT_USER, bind_consoles, bind_heard, fault,
    keep_consoles,
};
use crate::standby_api::{At, Certs, Failure, Files, LISTEN_RETRY};
use crate::{Addresses, Res, certs, standby_api};

/// How long its stop may take before it ends anyway: the API's listeners, the control and join
/// endpoints and the local sockets' servers give what is in progress `STOP_GRACE` (1 s), at the
/// same time. Its unit's `TimeoutStopSec=` is past it and, with the controller program's own stop,
/// within the agent's (`the_stop_fits_in_the_units_stop_timeout`).
pub(crate) const STOP_LIMIT: Duration = Duration::from_secs(5);

/// How often it says that it waits for its controller program.
const WAIT_SAID_EVERY: Duration = Duration::from_secs(60);
/// The wait before a relay or a state call that ended without a fault is opened again.
const REOPEN: Duration = Duration::from_secs(1);
/// How long its start waits for the first read of the member records.
const FIRST_READ: Duration = Duration::from_secs(5);
/// The wait before the member records are read again after a read that failed.
const READ_AGAIN: Duration = Duration::from_secs(1);
/// How long a controller that leads has had no scheduling program before the API says so
/// (`scheduler_not_running`): the time the liveness stream's server counts its calls by.
const NOT_RUNNING_AFTER: Duration = heard::TIMING.away_after;
/// How often what the API shows of the scheduler is looked at again, beside each change.
const SHOW_EVERY: Duration = Duration::from_millis(500);
/// How often the log says again that the leader has no scheduling program.
const NOT_RUNNING_SAID_EVERY: Duration = Duration::from_secs(60);

/// The keys and chains of its server certificates ([`certs::files`]), in its directory.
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
    /// by its own user; the liveness stream's is made beside them. `None`: a node.
    pub seam_dir: Option<PathBuf>,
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
    live(start(a), "the serving program").await
}

/// Runs what `start` starts until a signal stops the program ([`Running::stop`], [`STOP_LIMIT`] at
/// most) or one of its tasks ends, with a failure for its unit to start it again. `program`: how its
/// log names it.
pub(crate) async fn live(start: impl Future<Output = Res<Running>>, program: &str) -> Res<()> {
    let stop = crate::stop_signal();
    tokio::pin!(stop);
    let started = tokio::select! {
        r = start => r,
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
            tracing::error!(error = %why, "{program} ends (its unit starts it again)");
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
    let reach = Reach::of(a.seam_dir.clone())?;
    let client = reach
        .connect(SERVE, Caller::Serving, WAIT_SAID_EVERY)
        .await?;
    let mode = client.mode();
    let running = match mode {
        Mode::Services => services(&a, client).await?,
        Mode::NoServices => without_services(&a.data, a.at, client)?,
    };
    tracing::info!(?mode, "torngatd serving");
    Ok(running)
}

/// The tasks of this program, or of the customers': each gives why it ended.
pub(crate) struct Running {
    /// The listeners, which a stop waits for.
    pub(crate) listeners: JoinSet<String>,
    /// The others, which end with the process.
    pub(crate) tasks: JoinSet<String>,
    pub(crate) stop: tokio::sync::watch::Sender<bool>,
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

/// Keeps a call of `what` open, opened again after [`REOPEN`] when its connection was lost (a
/// stall of the same run; its client's fault ends the program otherwise): why it is not, once a
/// newer call, of another process of the program, took its place.
pub(crate) async fn kept_open<F>(what: &str, open: impl Fn() -> F) -> String
where
    F: Future<Output = Result<Ended, StoreError>>,
{
    while !matches!(open().await, Ok(Ended::Replaced)) {
        tokio::time::sleep(REOPEN).await;
    }
    format!("another program took {what}")
}

/// Mode services: everything a controller serves, on `client`'s store. An error is why it could
/// not start.
async fn services(a: &Args, client: Client) -> Res<Running> {
    let (data, at) = (a.data.as_path(), a.at);
    let ca_pem = client.ca_certificate_pem().to_owned();
    let ca_der = certs::leaf(ca_pem.as_bytes())?;
    let seam = Seam::connected(client.clone());
    let tls = tls(data, &ca_der)?;
    let uploads = uploads(data).await?;

    let members = Members::default();
    if let Err(e) = members.read(&client, FIRST_READ).await {
        tracing::warn!(error = %e,
            "cannot read the member records yet: until they are read, joins are served here, \
             passed on to no leader (the listeners' addresses are not checked against this \
             member's)");
    }
    let own = members.own_address(&client);
    if let Some(warning) = crate::join_warning(at.join, own) {
        tracing::warn!(join = %at.join, "{warning}");
    }

    let leader = Leader::new(client.clone(), client.records());
    let serving = Serving::new(seam.clone())
        .with_leader(leader)
        .with_cluster(client.cluster())
        .with_uploads(uploads.clone())
        .with_project_uploads(projects_uploads(a.seam_dir.as_deref())?);
    serving.current.read_from(Arc::new(client.clone()));

    // Renewed first if due (or expired); a missing pair is made, and a key without its
    // certificate gets one; a certificate without its key or a bad file stops the start: the API
    // has no plain HTTP to fall back to.
    let now = time::OffsetDateTime::now_utc();
    let asker = certs::Asker::on_handle(seam.clone(), ca_der.clone());
    for role in [ServerRole::Controller, ServerRole::Platform] {
        certs::finish(&tls, role, &asker, now).await?;
    }
    let cert = certs::ServerCert::load_or_issue(&tls, ServerRole::Controller, &asker, now).await?;
    let slot = cert.slot()?;
    let platform_cert =
        certs::ServerCert::load_or_issue(&tls, ServerRole::Platform, &asker, now).await?;
    let platform_slot = platform_cert.slot()?;

    // What the API shows of the scheduler, written by `show_scheduler` alone.
    let shown = SchedulerStatusHandle::default();
    let places = Places::operators();
    let operators = AppState {
        consoles: consoles(serving.links.clone()),
        leader: serving.leader.clone(),
        current: serving.current.clone(),
        scheduler: shown.clone(),
        uploads: Some(uploads.clone()),
        seam: seam.clone(),
        admin_keys: torngat_apiserver::admin_keys::KeyCache::new()?,
        ca_hash: torngat_pki::CaHash::of(&ca_der),
        cluster: client.cluster(),
        backup: torngat_apiserver::Backup::through(seam.clone()),
        runs: Runs::Services,
        places: places.clone(),
        loads: Loads::default(),
        formulas: Formulas::default(),
    };
    let (stop, stopped) = Stop::new();
    let control = torngat_controller::tls::listen(at.control, torngat_controller::CONTROL_BACKLOG)?;
    let join =
        torngat_controller::tls::listen(at.join, torngat_controller::join_service::JOIN_BACKLOG)?;
    // The liveness stream, once the control endpoint listens: a node that is up can be heard from
    // its opening on. The last step that can fail.
    let heard_socket = bind_heard(a.seam_dir.as_deref())?;
    let consoles_socket = bind_consoles(a.seam_dir.as_deref());

    let mut listeners = JoinSet::new();
    let mut tasks = JoinSet::new();
    let kept = standby_api::serve(
        operators_at(at, &members, &client),
        operators,
        platform_slot.clone(),
        stopped.clone(),
    );
    listeners.spawn(async move {
        kept.await;
        "operators' API stopped".into()
    });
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
    let endpoint =
        torngat_controller::serve_join(joins, join, slot.clone(), Some(pass), stopped.clone());
    listeners.spawn(async move { format!("join endpoint stopped: {:?}", endpoint.await) });
    let table = HeardThrough {
        live: serving.live.clone(),
        client: client.clone(),
        current: serving.current.clone(),
    };
    // What the scheduling program says goes to a handle of its own: a call that begins or ends
    // clears it.
    let said = SchedulerStatusHandle::default();
    let stream = heard::Server::new(Arc::new(table), said.clone());
    let (leader, calls) = (serving.leader.clone(), stream.calls());
    let stream = stream.serve(heard_socket, stopped.clone().requested());
    listeners.spawn(async move { format!("liveness stream stopped: {:?}", stream.await) });
    let reached = local_channel::Consoles::new(serving.seam.clone(), serving.links.clone());
    let seam_dir = a.seam_dir.clone();
    listeners.spawn(async move {
        let stop = stopped.clone();
        let serve = move |socket| {
            let server = channel::consoles::Server::new(reached.clone());
            let served = server.serve(socket, stopped.clone().requested());
            async move { served.await.map_err(|e| e.to_string()) }
        };
        let dir = seam_dir.as_deref();
        keep_consoles(dir, consoles_socket, LISTEN_RETRY, stop, serve).await;
        "consoles' socket stopped".into()
    });
    tasks.spawn(async move {
        let leads = || leader.leading() == Leading::Me;
        show_scheduler(leads, calls, said, shown, NOT_RUNNING_AFTER).await
    });

    tasks.spawn(log_places(places));
    tasks.spawn(fault(client.clone()));
    tasks.spawn(follow(client.clone(), serving.current.clone(), members));
    let renewer = certs::Renewer {
        certs: vec![(cert, slot), (platform_cert, platform_slot)],
        dir: tls,
        asker,
    };
    tasks.spawn(async move {
        renewer.run().await;
        "certificate renewal stopped".into()
    });
    // The platform's own organization (#553), on a cluster set up before there was one.
    let (leader, kv) = (serving.leader.clone(), serving.seam.clone());
    tasks.spawn(async move {
        let leads = || leader.leading() == Leading::Me;
        let every = torngat_apiserver::LOOK_EVERY;
        torngat_apiserver::ensure_while_leading(&kv, leads, every).await;
        std::future::pending().await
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
        kept_open("the boot attestation's relay", || {
            asked.serve_relay(links.clone())
        })
        .await
    });
    // Only now, with the nodes' TCP listeners open.
    let (serves, said) = tokio::sync::watch::channel(true);
    tasks.spawn(async move {
        let _serves = serves;
        kept_open("the state", || client.report_serving(said.clone())).await
    });
    Ok(Running {
        listeners,
        tasks,
        stop,
    })
}

/// The directory of this program's server certificates in `data`, without a pair of another cluster
/// nor the customers' API's, which this program had before that API moved into a program of its own
/// (#571): a key nothing serves with is not kept.
fn tls(data: &Path, ca_der: &[u8]) -> Res<PathBuf> {
    let tls = data.join(TLS_DIR);
    crate::private_dir(&tls)?;
    certs::remove(&tls, ServerRole::Api)?;
    certs::drop_other_clusters(&tls, ca_der)?;
    Ok(tls)
}

/// Where the uploads of customers' projects are read from: the customers' program's socket. Those of
/// the platform's images, and of `system`'s projects, are this program's own (#571).
fn projects_uploads(test: Option<&Path>) -> Res<local_channel::FinishedUploads> {
    let name = channel::UPLOADS_SOCKET;
    let config = crate::seam_sockets::channel(test, TENANT_UPLOADS, name, TENANT_USER)?;
    let customers = channel::uploads::Reader::new(&config);
    Ok(local_channel::FinishedUploads::new(customers, None))
}

/// Logs what an API's `places` held back ([`Places::log_every_minute`]).
pub(crate) async fn log_places(places: Places) -> String {
    places.log_every_minute().await;
    "the log of the API's requests at once stopped".into()
}

/// The uploads of the program whose directory is `data` (this one, or the customers'), once the
/// temporary files a request left when it ended in the middle of one are gone (#443, Q378 a):
/// called before any listener serves, so no request is under way.
pub(crate) async fn uploads(data: &Path) -> Res<torngat_uploads::Uploads> {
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
    // The disk is the store's too.
    Ok(uploads.keeping_free())
}

/// Where this member's operators' API listens (#571): on the network at `--platform-api-tls`, else
/// at this member's peer address, port 8444, from its record as this program last read it behind
/// the leader, else as its controller program gave it (`Describe`), which needs no leader.
fn operators_at(at: Addresses, members: &Members, client: &Client) -> At {
    let (members, client) = (members.clone(), client.clone());
    let peer = move || {
        members
            .own_address(&client)
            .or_else(|| client.peer_address())
    };
    let given = at.platform_api_tls;
    if let Some(warning) = given.and_then(|g| crate::platform_api_tls_warning(g, peer())) {
        tracing::warn!("{warning}");
    }
    At {
        loopback: at.platform_api,
        network: Arc::new(move || given.or_else(|| peer().map(crate::platform_address))),
        retry: LISTEN_RETRY,
    }
}

/// Mode no services: the operators' API of a member that does not run the controller's services
/// ([`crate::standby_api`]), which sends the administrator to the leader. It opens neither the
/// control nor the join endpoint and never says that it serves.
fn without_services(data: &Path, at: Addresses, client: Client) -> Res<Running> {
    let ca_der = certs::leaf(client.ca_certificate_pem().as_bytes())?;
    let tls = tls(data, &ca_der)?;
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
        // It serves its version alone, which takes no place.
        places: Places::operators(),
        loads: Loads::default(),
        formulas: Formulas::default(),
        // No scheduler runs on a standby: `status.scheduler` is never shown here.
        scheduler: SchedulerStatusHandle::default(),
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
                let answer = seam.server_certificate(ServerRole::Platform, csr).await;
                answer.map(|c| c.chain_pem).map_err(Failure::from)
            })
        }),
        learns: Arc::new(move || known.learns(id)),
        slot,
    };
    let at = operators_at(at, &members, &client);
    let (stop, stopped) = Stop::new();
    let mut listeners = JoinSet::new();
    listeners.spawn(async move {
        standby_api::serve_once_held(at, state, held, stopped).await;
        "operators' API stopped".into()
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

/// What the API shows of the scheduler ([`scheduler_shows`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shows {
    /// Nothing: this controller does not lead, or its scheduling program said nothing yet.
    Nothing,
    /// What the scheduling program says.
    Said,
    /// Paused, for this reason, since then.
    Paused(&'static str, Instant),
}

/// What is shown of the scheduler at `now` on a controller that has led since `led` (`None`: it
/// does not take itself for the leader) and whose program began at `started`, from what the
/// liveness stream's server knows of its `calls` (#144 S2-8c, owner's decision Q525 a):
/// - no call open, and none that stayed for `after`, counted from the latest of the program's
///   start, the new lead and the end of the last call that stayed or was refused the table
///   ([`heard::Calls::last`]): `scheduler_not_running`, since then, also between the calls of a
///   program that ends again and again;
/// - the scheduling program calls and is not given the table, since heartbeats may be missed: it
///   places nothing until it is, which is `waiting_for_nodes`, not a scheduling program away;
/// - else what it says on its call.
fn scheduler_shows(
    now: Instant,
    started: Instant,
    led: Option<Instant>,
    calls: &heard::Calls,
    after: Duration,
) -> Shows {
    use torngat_api::node::{SCHEDULER_NOT_RUNNING, SCHEDULER_WAITING_FOR_NODES};
    let Some(led) = led else {
        return Shows::Nothing;
    };
    let there = calls.last.unwrap_or(started).max(started).max(led);
    if !calls.open && now.saturating_duration_since(there) >= after {
        return Shows::Paused(SCHEDULER_NOT_RUNNING, there);
    }
    match calls.withheld {
        Some(since) => Shows::Paused(SCHEDULER_WAITING_FOR_NODES, since.max(led)),
        None if calls.open => Shows::Said,
        None => Shows::Nothing,
    }
}

/// Writes in `shown`, which the API reads, what [`scheduler_shows`] gives, at each change of
/// `calls` and of what the scheduling program `said`, and every [`SHOW_EVERY`]; warns once a
/// minute while the leader has no scheduling program. Display only: nothing decides from it. It
/// ends once the stream's server is gone.
async fn show_scheduler(
    leads: impl Fn() -> bool,
    mut calls: tokio::sync::watch::Receiver<heard::Calls>,
    said: SchedulerStatusHandle,
    shown: SchedulerStatusHandle,
    after: Duration,
) -> String {
    let started = Instant::now();
    let mut led = None;
    // The pause shown, with its beginning on the wall clock, told once.
    let mut paused: Option<(Shows, time::OffsetDateTime)> = None;
    let mut warned: Option<Instant> = None;
    let mut told = said.changes();
    let mut every = tokio::time::interval(SHOW_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let now = Instant::now();
        led = leads().then(|| led.unwrap_or(now));
        let shows = scheduler_shows(now, started, led, &calls.borrow_and_update(), after);
        let status = match shows {
            Shows::Nothing => None,
            Shows::Said => said.get(),
            Shows::Paused(reason, since) => {
                let (_, at) = *paused.insert(paused.filter(|(p, _)| *p == shows).unwrap_or((
                    shows,
                    time::OffsetDateTime::now_utc() - now.saturating_duration_since(since),
                )));
                if reason == torngat_api::node::SCHEDULER_NOT_RUNNING
                    && warned.is_none_or(|w| w.elapsed() >= NOT_RUNNING_SAID_EVERY)
                {
                    tracing::warn!(
                        for_s = now.saturating_duration_since(since).as_secs(),
                        "this controller leads and has no scheduling program: nothing is placed \
                         and no delete finishes until it is back (said once a minute)"
                    );
                    warned = Some(now);
                }
                Some(SchedulerStatus {
                    state: SchedulerRunState::Paused,
                    reason: Some(reason.into()),
                    since: Some(at),
                })
            }
        };
        shown.set(status);
        tokio::select! {
            r = calls.changed() => {
                if r.is_err() {
                    return "the liveness stream's server is gone".into();
                }
            }
            // Its sender is `said`, held here.
            _ = told.changed() => {}
            _ = every.tick() => {}
        }
    }
}

/// The liveness table as the scheduling program is told it: nothing is heard while this program
/// has no connection to its controller program, since it can then admit no heartbeat. After such a
/// gap it has listened since the connection made after it ([`Client::connected_since`]), so a lead
/// that stood through the gap finds a later opening and calls no node offline for it.
#[derive(Debug, Clone)]
struct HeardThrough {
    live: Liveness,
    client: Client,
    /// This controller's confirmations over the serving socket, for the stream.
    current: Current,
}

/// What the liveness stream sends (#144 S2-8b): the table, since when it has listened through the
/// connection ([`HeardThrough::listening`]), and, on a controller that takes itself for the leader, since its
/// confirmations over the serving socket were last answered in time without a break
/// ([`Current::unbroken_since`]). While they are not answered, or each only after 3 s or more
/// ([`torngat_members::leader::CONFIRMED_FOR`]; the controller program answers one within 3 s, so
/// the calls wait), a heartbeat's checks fail with them, though the scheduling socket's calls may
/// be answered: the scheduling program would take nodes that live for silent. The stream ends
/// after [`torngat_members::leader::CONFIRM_GRACE`] of it, and its next opening is after that gap.
impl heard::Table for HeardThrough {
    fn heard_after(&self, mark: u64) -> (Vec<(Uuid, Instant)>, u64) {
        heard::Table::heard_after(&self.live, mark)
    }

    fn since(&self) -> Option<Instant> {
        self.current.unbroken_since(self.listening()?)
    }
}

impl HeardThrough {
    /// Since when the table has listened through the connection without a break.
    fn listening(&self) -> Option<Instant> {
        use torngat_seam::heard::Table as _;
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

/// What a listener of the API serves, and whom it lets in.
pub(crate) enum Serves {
    /// The operators' side, the only one that takes administrators' keys (Q839).
    Operators(Listener),
    /// The customers' side on the network, to people and service accounts of organizations too.
    Customers(CustomersApi),
    /// The same to browsers, which are asked for no certificate. Its connections end with it.
    Browsers(CustomersApi),
}

/// One listener of a side of the API: each with handshakes and connections of its own, so that a
/// flood on the network one does not hold back the loopback one, nor one side the other.
pub(crate) fn api_listener(
    addr: SocketAddr,
    serves: Serves,
    slot: Arc<CertSlot>,
    state: AppState,
    stop: Stop,
) -> Res<impl Future<Output = Result<(), String>> + Send + 'static> {
    let (l, clients) = match serves {
        Serves::Browsers(_) => (tls::listen_for_browsers(addr), Clients::Browsers),
        // Not small: an image is uploaded there.
        Serves::Customers(_) | Serves::Operators(_) => {
            (tls::listen(addr, tls::API_BACKLOG), Clients::Programs)
        }
    };
    let l = l.map_err(|e| format!("API on {addr}: {e}"))?;
    let conns = api_incoming_of(clients, l, slot, stop.clone())?;
    Ok(async move {
        let over = stop.clone().handshakes_over();
        let served = async {
            match serves {
                Serves::Operators(which) => {
                    serve_tls_until(conns, Side::Platform, state, which, over, STOP_GRACE).await
                }
                Serves::Customers(api) => {
                    let which = Listener::Network;
                    serve_customers_until(conns, api, which, over, STOP_GRACE).await
                }
                Serves::Browsers(api) => {
                    let which = Listener::Browsers;
                    serve_customers_until(conns, api, which, over, STOP_GRACE).await
                }
            }
        };
        match stop.clone().bound(served).await {
            // Its connections end with the stop, once its last handshake did.
            Err(ServeError::Stopped) if stop.is_requested() => Ok(()),
            r => r.map_err(|e| format!("API on {addr}: {e}")),
        }
    })
}

/// The consoles of the operators' side (`system`'s instances), reached through the nodes connected to
/// this controller.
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

    /// The serving program logs what its API held back (`a_minute_with_refusals_is_logged_once`,
    /// `crates/apiserver`): of the places its requests take, by one of the program's own tasks.
    #[test]
    fn the_api_s_places_are_logged_by_a_task_of_the_program() {
        let code = include_str!("serve.rs");
        let code = code.split("#[cfg(test)]\nmod tests").next().unwrap();
        // The customers' program (#571) as this one, each for its own side's places.
        let customers = include_str!("tenant.rs");
        for (code, made) in [
            (code, "let places = Places::operators();"),
            (customers, "let places = Places::default();"),
        ] {
            for once in [
                made,
                "places: places.clone(),",
                "tasks.spawn(log_places(places));",
            ] {
                assert_eq!(code.matches(once).count(), 1, "{once}");
            }
        }
        assert_eq!(code.matches("places.log_every_minute().await;").count(), 1);
    }

    /// #571: the pair of the customers' API that this program had is gone from its directory at its
    /// first start, whatever is left of it, and its own pairs stay. (Both modes start with this:
    /// `the_serving_program_opens_no_customers_listener`,
    /// `a_standby_serves_the_api_with_a_certificate_the_leader_issued`.)
    #[test]
    fn the_serving_program_removes_the_old_api_key() {
        let ca = torngat_pki::Ca::generate().unwrap();
        for old in [&["api.key", "api.pem"][..], &["api.key"], &["api.pem"], &[]] {
            let data = tempfile::tempdir().unwrap();
            let dir = data.path().join(TLS_DIR);
            std::fs::create_dir(&dir).unwrap();
            for f in ["platform-api.key", "controller.key"].iter().chain(old) {
                std::fs::write(dir.join(f), "a key").unwrap();
            }
            assert_eq!(tls(data.path(), ca.cert_der()).unwrap(), dir);
            let left = std::fs::read_dir(&dir).unwrap();
            let mut left: Vec<_> = left.map(|f| f.unwrap().file_name()).collect();
            left.sort();
            assert_eq!(left, ["controller.key", "platform-api.key"], "{old:?}");
        }
    }

    /// A store of one replica that leads.
    async fn leads(dir: &Path) -> torngat_store::Store {
        let net = torngat_store::testnet::TestNet::default();
        let config = torngat_store::default_config();
        let store = torngat_store::Store::open(dir, 1, config, net.factory(1))
            .await
            .unwrap();
        net.register(1, store.raft().clone());
        let voters = std::collections::BTreeMap::from([(1, torngat_store::Node::default())]);
        store.initialize(voters).await.unwrap();
        let leads = store.raft().wait(Some(Duration::from_secs(10)));
        leads.current_leader(1, "leader").await.unwrap();
        store
    }

    /// The leader's read indexes, each answered only after the time the test holds them for, or
    /// once it holds them no more.
    #[derive(Debug)]
    struct Held(
        torngat_seam::testing::LeaderReads,
        tokio::sync::watch::Receiver<Option<Duration>>,
    );

    impl torngat_members::leader::ReadIndexed for Held {
        fn apply_read_index(
            &self,
            by: tokio::time::Instant,
        ) -> torngat_members::leader::Answer<'_, u64> {
            Box::pin(async move {
                let mut held = self.1.clone();
                let hold = *held.borrow_and_update();
                if let Some(hold) = hold {
                    let let_go = held.wait_for(Option::is_none);
                    let _ = tokio::time::timeout(hold, let_go).await;
                }
                self.0.apply_read_index(by).await
            })
        }

        fn read_prefixes(
            &self,
            prefixes: Vec<torngat_store::Prefix>,
            by: tokio::time::Instant,
        ) -> torngat_members::leader::Answer<'_, torngat_members::leader::Read> {
            self.0.read_prefixes(prefixes, by)
        }
    }

    /// Waits, at most 30 s, until `done` holds.
    async fn until(what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(Instant::now() < deadline, "not in time: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// S6-N3, S8-N3 (#144 S2-8b): the liveness stream over this program's table and its real
    /// client of the serving socket, while the scheduling socket of the same leader answers
    /// throughout, as it would a scheduling program that judges the nodes. A gap of the serving
    /// socket alone ends the stream, and its next opening is after the gap: its connection lost
    /// (fails first with the table's own opening, S2-8a's: the stream lived through it); and its
    /// connection standing but every place of its calls taken, so that no heartbeat is admitted
    /// (fails first without the leader's confirmations counted: the connection never broke); and
    /// each call waiting about 3.5 s for a place, so that the confirmations do come, too late for
    /// a heartbeat's checks (review round 1; fails first with [`Lead::Lost`] as the condition: the
    /// lead only waits). Before them, a normal leader's stream stays open over a run of
    /// confirmations longer than the grace.
    ///
    /// [`Lead::Lost`]: torngat_members::leader::Lead::Lost
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_gap_of_the_serving_socket_alone_opens_the_liveness_stream_again() {
        use torngat_members::leader::ReadIndexed as _;
        use torngat_seam::testing::{HeardOverSocket, LeaderReads, over_socket};
        let dir = tempfile::tempdir().unwrap();
        let store = leads(dir.path()).await;
        let (hold, held) = tokio::sync::watch::channel(None);
        let over = async |here: Seam| {
            over_socket(
                here,
                Arc::new(Held(LeaderReads(store.clone()), held.clone())),
                Arc::new(|_| None),
                torngat_store::ClusterUid::from_bytes([7; 16]),
                "the CA's certificate".into(),
            )
            .await
        };
        let mut serves = over(Seam::serving(store.clone(), None)).await;
        let schedules = over(Seam::scheduling(store.clone())).await;
        // The scheduling socket confirms the lead: asked again if it was late, under load.
        let confirms = async || {
            let end = Instant::now() + Duration::from_secs(30);
            while let Err(e) = schedules.seam.confirm_leader().await {
                assert!(Instant::now() < end, "the scheduling socket: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        // The control service, whose node index confirms the lead over the serving socket.
        let serving = Serving::new(serves.seam.clone());
        let _service = torngat_controller::ControlService::new(serving.clone());
        let client = serves.seam.client().unwrap().clone();
        let table = HeardThrough {
            live: serving.live.clone(),
            client: client.clone(),
            current: serving.current.clone(),
        };
        let shown = torngat_seam::SchedulerStatusHandle::default();
        let table = Arc::new(table);
        // The table itself tells a gap: under load the listener is also blind for its own reasons
        // (its last message too old), which begin and end no gap of the serving socket.
        let tells = || torngat_seam::heard::Table::since(&*table).is_some();
        let mut server =
            HeardOverSocket::new(table.clone(), shown.clone(), torngat_seam::heard::TIMING);
        server.start();
        let l = torngat_seam::heard::Listener::start(server.config(), shown);
        until("opened", || l.since().is_some()).await;
        let node = Uuid::new_v4();
        let at = Instant::now();
        serving.live.touch_at(node, at);
        until("heard", || l.last_heard(node) == Some(at)).await;
        let opening = l.since();
        let end = Instant::now() + torngat_members::leader::CONFIRM_GRACE + Duration::from_secs(2);
        while Instant::now() < end {
            assert_eq!(l.since(), opening, "a normal leader's stream ended");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Its connection lost.
        serves.stop_server().await;
        until("a gap with the connection", || !tells()).await;
        until("ended with the connection", || l.since().is_none()).await;
        confirms().await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(l.since(), None, "opened without a connection");
        let gap = Instant::now();
        serves.start_server();
        let opened_after = |gap| l.since().is_some_and(|s| s > gap);
        until("opened after the gap", || opened_after(gap)).await;
        until("heard again", || l.last_heard(node) == Some(at)).await;

        // Its connection stands, its calls find no place.
        hold.send(Some(Duration::from_secs(600))).unwrap();
        let by = tokio::time::Instant::now() + Duration::from_secs(60);
        let taken: Vec<_> = (0..torngat_seam::bounds::CALLS_IN_FLIGHT)
            .map(|_| {
                let client = client.clone();
                // Asked again if it fails (a connection cut under load, as at the release of all of
                // them at once): it takes its place again, and is answered by then.
                tokio::spawn(async move {
                    while let Err(e) = client.apply_read_index(by).await {
                        assert!(tokio::time::Instant::now() < by, "not answered: {e}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
            })
            .collect();
        let connected = client.connected_since();
        assert!(connected.is_some());
        until("a gap while starved", || !tells()).await;
        until("ended while starved", || l.since().is_none()).await;
        assert_eq!(client.connected_since(), connected, "the connection broke");
        confirms().await;
        let gap = Instant::now();
        hold.send(None).unwrap();
        for t in taken {
            t.await.unwrap();
        }
        until("opened once served again", || opened_after(gap)).await;
        let connected = client.connected_since();
        assert!(connected.is_some());

        // Twice as many callers as places, their calls spread over the 3.5 s each takes: every
        // call waits about that long for its place.
        let each = Duration::from_millis(3500);
        hold.send(Some(each)).unwrap();
        let places = u32::try_from(torngat_seam::bounds::CALLS_IN_FLIGHT).unwrap();
        let mut callers = JoinSet::new();
        for i in 0..2 * places {
            let client = client.clone();
            callers.spawn(async move {
                tokio::time::sleep(each / places * (i % places)).await;
                loop {
                    let by = tokio::time::Instant::now() + Duration::from_secs(60);
                    let _ = client.apply_read_index(by).await;
                }
            });
        }
        until("a gap while every call waits", || !tells()).await;
        // Taken here: a call may yet find a place in time and end this gap before the callers do.
        let gap = Instant::now();
        let ended = || l.since().is_none_or(|s| s > gap);
        until("ended while every call waits", ended).await;
        assert_eq!(client.connected_since(), connected, "the connection broke");
        confirms().await;
        callers.shutdown().await;
        hold.send(None).unwrap();
        until("opened once in time again", || opened_after(gap)).await;
        drop((l, server, serves, schedules));
        store.shutdown().await.unwrap();
    }

    /// #144 S2-8b, review round 1: what the stream is told of a break. A loss of the confirmations
    /// that began and ended between two looks at the table gives it a later time (fails first: the
    /// same one before and after); a controller that does not take itself for the leader keeps its
    /// stream, though nothing confirms it (fails without that half of the condition).
    #[tokio::test(flavor = "multi_thread")]
    async fn the_stream_s_table_tells_each_break_and_keeps_a_follower_s_stream() {
        use torngat_seam::testing::{LeaderReads, over_socket};
        let through = async |store: &torngat_store::Store| {
            let reads = Arc::new(LeaderReads(store.clone()));
            let cluster = torngat_store::ClusterUid::from_bytes([7; 16]);
            let here = Seam::serving(store.clone(), None);
            over_socket(here, reads, Arc::new(|_| None), cluster, "the CA's".into()).await
        };
        let table = |client: &Client, current: &Current| HeardThrough {
            live: Liveness::default(),
            client: client.clone(),
            current: current.clone(),
        };
        let told = torngat_seam::heard::Table::since;

        let dir = tempfile::tempdir().unwrap();
        let store = leads(dir.path()).await;
        let serves = through(&store).await;
        let client = serves.seam.client().unwrap();
        let grace = Duration::from_millis(1500);
        let current = Current::with_bounds(client.clone(), Duration::from_millis(500), grace);
        let t = table(client, &current);
        assert_eq!(told(&t), None, "leads, never confirmed");
        current.record(Instant::now(), &Ok(()));
        let before = told(&t).unwrap();
        tokio::time::sleep(grace + Duration::from_millis(50)).await;
        current.record(Instant::now(), &Ok(()));
        assert!(told(&t).unwrap() > before, "a loss between two looks");
        drop(serves);
        store.shutdown().await.unwrap();

        let dir = tempfile::tempdir().unwrap();
        let net = torngat_store::testnet::TestNet::default();
        let config = torngat_store::default_config();
        let store = torngat_store::Store::open(dir.path(), 1, config, net.factory(1))
            .await
            .unwrap();
        let serves = through(&store).await;
        let client = serves.seam.client().unwrap();
        let t = table(client, &Current::new(client.clone()));
        assert!(t.listening().is_some());
        assert_eq!(told(&t), t.listening(), "it does not lead");
        drop(serves);
        store.shutdown().await.unwrap();
    }

    /// #144 S2-8c (spec-144-s2-8 section 17): what the API shows of the scheduler, case by case.
    /// The 5 s of a scheduling program that is away are counted from the latest of the serving
    /// program's start, the new lead and the last call; a program that calls and is not given the
    /// table is not away.
    #[test]
    fn a_scheduling_program_is_away_only_when_it_does_not_call() {
        use torngat_api::node::{SCHEDULER_NOT_RUNNING, SCHEDULER_WAITING_FOR_NODES};
        let zero = Instant::now();
        let at = |s: u64| zero + Duration::from_secs(s);
        let calls = |open, last: Option<u64>, withheld: Option<u64>| {
            let mut c = heard::Calls::default();
            (c.open, c.last, c.withheld) = (open, last.map(at), withheld.map(at));
            c
        };
        let shows = |now, led: Option<u64>, c: &heard::Calls| {
            scheduler_shows(at(now), at(10), led.map(at), c, NOT_RUNNING_AFTER)
        };
        let away = |since| Shows::Paused(SCHEDULER_NOT_RUNNING, at(since));
        let waits = |since| Shows::Paused(SCHEDULER_WAITING_FOR_NODES, at(since));
        // It does not lead: nothing, whatever the calls.
        for c in [calls(false, None, None), calls(true, Some(20), Some(20))] {
            assert_eq!(shows(1000, None, &c), Shows::Nothing);
        }
        // Never called: from the serving program's start, or the lead's if later.
        let never = calls(false, None, None);
        assert_eq!(shows(14, Some(10), &never), Shows::Nothing);
        assert_eq!(shows(15, Some(10), &never), away(10));
        assert_eq!(shows(104, Some(100), &never), Shows::Nothing);
        assert_eq!(shows(105, Some(100), &never), away(100));
        // Its last call ended.
        let ended = calls(false, Some(200), None);
        assert_eq!(shows(204, Some(100), &ended), Shows::Nothing);
        assert_eq!(shows(205, Some(100), &ended), away(200));
        // A new lead after a call that ended long ago.
        assert_eq!(shows(304, Some(300), &ended), Shows::Nothing);
        // One that calls: its word, for as long as its call is open.
        assert_eq!(
            shows(900, Some(100), &calls(true, Some(200), None)),
            Shows::Said
        );
        // Not given the table: it calls every 2 s or sooner.
        for open in [false, true] {
            assert_eq!(
                shows(302, Some(100), &calls(open, Some(300), Some(250))),
                waits(250)
            );
            assert_eq!(
                shows(302, Some(299), &calls(open, Some(300), Some(250))),
                waits(299)
            );
        }
        // Then away too.
        assert_eq!(
            shows(305, Some(100), &calls(false, Some(300), Some(250))),
            away(300)
        );
        // A program that ends again and again (fails first: each call began the 5 s again): it
        // stayed until 400, then calls that live 1 s every 3 s. Between them it is away since 400,
        // one beginning, from 405 on; while a call is open, its word.
        let mut c = heard::Calls::default();
        let call = c.came(at(300), NOT_RUNNING_AFTER);
        assert!(c.ended(call, at(400), false, NOT_RUNNING_AFTER));
        for n in 0..90 {
            let came = 402 + 3 * n;
            let between = if came < 405 {
                Shows::Nothing
            } else {
                away(400)
            };
            assert_eq!(
                shows(came, Some(100), &c),
                between,
                "before the call at {came}"
            );
            let call = c.came(at(came), NOT_RUNNING_AFTER);
            assert_eq!(shows(came, Some(100), &c), Shows::Said);
            assert!(c.ended(call, at(came + 1), false, NOT_RUNNING_AFTER));
        }
        // Calls as short that end for a gap are of a program that is there.
        for n in 0..10 {
            let call = c.came(at(700 + 2 * n), NOT_RUNNING_AFTER);
            assert!(c.ended(call, at(700 + 2 * n), true, NOT_RUNNING_AFTER));
            assert_eq!(shows(702 + 2 * n, Some(100), &c), waits(700));
        }
        // One replaced by a newer call: the older one had stayed, so the newer one's early end
        // counts from the change.
        let mut c = heard::Calls::default();
        let older = c.came(at(800), NOT_RUNNING_AFTER);
        let newer = c.came(at(900), NOT_RUNNING_AFTER);
        assert!(!c.ended(older, at(900), false, NOT_RUNNING_AFTER));
        assert!(c.ended(newer, at(901), false, NOT_RUNNING_AFTER));
        assert_eq!(shows(904, Some(100), &c), Shows::Nothing);
        assert_eq!(shows(905, Some(100), &c), away(900));
    }

    /// S8 (#144 S2-8c, Q525 a; fails first: the state shown was the loops' own, in this program):
    /// over the real stream, what the API shows is the scheduling program's word while its stream
    /// lives, nothing just after, and `scheduler_not_running` once it was away for the time
    /// given, with one beginning; it is its word again once it is back; while the table is
    /// withheld, `waiting_for_nodes`; and on a controller that does not lead, nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_state_is_shown_only_while_its_stream_lives() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        use torngat_seam::heard::{Listener, Table};
        use torngat_seam::testing::{HEARD_TIMING, HeardOverSocket};
        /// A table that listens, or may miss heartbeats, as the test says.
        #[derive(Debug)]
        struct Listens(AtomicBool, Instant);
        impl Table for Listens {
            fn heard_after(&self, _: u64) -> (Vec<(Uuid, Instant)>, u64) {
                (Vec::new(), 0)
            }
            fn since(&self) -> Option<Instant> {
                self.0.load(SeqCst).then_some(self.1)
            }
        }
        let table = Arc::new(Listens(true.into(), Instant::now()));
        let after = Duration::from_secs(2);
        let timing = heard::Timing {
            away_after: after,
            ..HEARD_TIMING
        };
        let (said, shown) = (
            SchedulerStatusHandle::default(),
            SchedulerStatusHandle::default(),
        );
        let mut server = HeardOverSocket::new(table.clone(), said.clone(), timing);
        server.start();
        let leads = Arc::new(AtomicBool::new(true));
        let (of, calls, writes) = (leads.clone(), server.calls(), shown.clone());
        let shows = tokio::spawn(async move {
            show_scheduler(|| of.load(SeqCst), calls, said, writes, after).await
        });
        let reason = || shown.get().and_then(|s| s.reason);
        let away = || reason().as_deref() == Some("scheduler_not_running");
        let placing = SchedulerStatus {
            state: SchedulerRunState::Placing,
            reason: None,
            since: None,
        };
        let says = SchedulerStatusHandle::default();
        says.set(Some(placing.clone()));
        let client = || {
            let clock = Arc::new(Instant::now);
            Listener::start_with_clock(server.config(), says.clone(), HEARD_TIMING, clock)
        };

        let l = client();
        until("its word", || shown.get().as_ref() == Some(&placing)).await;
        let end = Instant::now() + after + Duration::from_millis(500);
        while Instant::now() < end {
            assert!(!away(), "its stream lives");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        until("still its word", || shown.get().as_ref() == Some(&placing)).await;
        let end = Instant::now();
        drop(l);
        until("not its word", || shown.get().as_ref() != Some(&placing)).await;
        assert!(shown.get().is_none() || end.elapsed() >= after);
        until("away", away).await;
        assert!(end.elapsed() >= after, "{:?}", end.elapsed());
        let first = shown.get();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(shown.get(), first, "one pause, one beginning");
        // It ends again and again, soon after it called: still away between its calls.
        for _ in 0..5 {
            let l = client();
            until("its word", || shown.get().as_ref() == Some(&placing)).await;
            drop(l);
            until("not its word", || shown.get().as_ref() != Some(&placing)).await;
            until("away between its calls", || shown.get() == first).await;
        }

        let l = client();
        until("its word again", || shown.get().as_ref() == Some(&placing)).await;
        table.0.store(false, SeqCst);
        until("withheld", || {
            reason().as_deref() == Some("waiting_for_nodes")
        })
        .await;
        let end = Instant::now() + after * 4;
        while Instant::now() < end {
            assert!(!away(), "it calls");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        table.0.store(true, SeqCst);
        until("given again", || shown.get().as_ref() == Some(&placing)).await;

        leads.store(false, SeqCst);
        until("it does not lead", || shown.get().is_none()).await;
        drop(l);
        tokio::time::sleep(after + Duration::from_millis(800)).await;
        assert_eq!(shown.get(), None);
        // A new lead: the time is counted from it.
        leads.store(true, SeqCst);
        let led = Instant::now();
        until("away under the new lead", away).await;
        assert!(led.elapsed() >= after, "{:?}", led.elapsed());
        // The stream's server gone: the task ends, and the program with it.
        server.stop().await;
        let why = tokio::time::timeout(Duration::from_secs(10), shows).await;
        assert!(
            why.unwrap()
                .unwrap()
                .contains("the liveness stream's server")
        );
    }

    /// Section 17 of spec-144-s2-8 (#144 S2-8c), over the real stream and the real confirmations: a
    /// member that does not lead keeps its stream open, past the grace of the confirmations it
    /// has none of; at a new lead the stream opens once more, after the lead, and then stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_lead_opens_the_stream_once_and_a_follower_s_stays_open() {
        use torngat_seam::testing::{HeardOverSocket, LeaderReads, over_socket};
        let dir = tempfile::tempdir().unwrap();
        let net = torngat_store::testnet::TestNet::default();
        let config = torngat_store::default_config();
        let store = torngat_store::Store::open(dir.path(), 1, config, net.factory(1))
            .await
            .unwrap();
        net.register(1, store.raft().clone());
        let serves = over_socket(
            Seam::serving(store.clone(), None),
            Arc::new(LeaderReads(store.clone())),
            Arc::new(|_| None),
            torngat_store::ClusterUid::from_bytes([7; 16]),
            "the CA's certificate".into(),
        )
        .await;
        let serving = Serving::new(serves.seam.clone());
        let _service = torngat_controller::ControlService::new(serving.clone());
        let table = HeardThrough {
            live: serving.live.clone(),
            client: serves.seam.client().unwrap().clone(),
            current: serving.current.clone(),
        };
        let table = Arc::new(table);
        // The table tells whether its stream has a gap: under load the listener is also blind for
        // its own reasons (its last message too old).
        let tells = || heard::Table::since(&*table);
        let told = SchedulerStatusHandle::default();
        let mut server = HeardOverSocket::new(table.clone(), told.clone(), heard::TIMING);
        server.start();
        let l = heard::Listener::start(server.config(), told);
        until("opened", || l.since().is_some()).await;
        let stays = async |what: &str| {
            let since = tells();
            assert!(since.is_some(), "{what}");
            let end =
                Instant::now() + torngat_members::leader::CONFIRM_GRACE + Duration::from_secs(1);
            while Instant::now() < end {
                assert_eq!(tells(), since, "{what}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            until("open", || l.since().is_some()).await;
        };
        stays("a gap on a follower").await;
        let led = Instant::now();
        let voters = std::collections::BTreeMap::from([(1, torngat_store::Node::default())]);
        store.initialize(voters).await.unwrap();
        until("a gap at the lead", || tells().is_some_and(|s| s > led)).await;
        until("opened after the lead", || {
            l.since().is_some_and(|s| s > led)
        })
        .await;
        stays("a gap on a leader").await;
        drop((l, server, serves));
        store.shutdown().await.unwrap();
    }

    /// The serving program ends when any of its tasks does (S6-N3), a listener's as the liveness
    /// stream's or another: what [`serve`] then exits with is why it ended.
    #[tokio::test]
    async fn the_serving_program_ends_when_one_of_its_tasks_ends() {
        for listener in [true, false] {
            let mut running = Running {
                listeners: JoinSet::new(),
                tasks: JoinSet::new(),
                stop: tokio::sync::watch::Sender::new(false),
            };
            running.listeners.spawn(std::future::pending());
            running.tasks.spawn(std::future::pending());
            let of = if listener {
                &mut running.listeners
            } else {
                &mut running.tasks
            };
            of.spawn(async { "one stopped".into() });
            let why = tokio::time::timeout(Duration::from_secs(10), running.ended()).await;
            assert_eq!(why.unwrap(), "one stopped");
        }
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

    /// The root steps of the serving program's unit: the liveness stream's directory (#144 S2-8b)
    /// and the consoles' (#571), which an older base image without that user goes without (`-`).
    const ROOT_STEPS: [&str; 2] = [
        "+/usr/bin/install -d -m 2750 -o torngat-serving -g torngat-scheduling \
         /run/torngat-controller/heard",
        "-+/usr/bin/install -d -m 2750 -o torngat-serving -g torngat-tenant \
         /run/torngat-controller/console",
    ];

    /// S6-N1 (#144 S2-6e): its unit runs it as its own user, with no capability, two root steps
    /// (the liveness stream's directory, #144 S2-8b; the consoles', #571), a directory of its own,
    /// and no access to the controller program's directory nor to the node's state; `/run` is
    /// read-only to it but for those socket directories, the agent's socket hidden. Nothing enables
    /// it. Its sandbox is the controller program's, line by line, but for the socket directories
    /// each program binds in and for what each hides.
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
            // No shared memory or message queue of the host's (#144 S2-8d).
            ("PrivateIPC", "yes"),
            // Its one command. Its root steps and where it may write in `/run`:
            // `the_liveness_directory_is_made_by_root`.
            ("ExecStart", "/usr/bin/torngatd serve"),
            // Restarted after each failure, never given up on.
            ("Restart", "on-failure"),
            ("RestartSec", "2s"),
            ("StartLimitIntervalSec", "0"),
        ] {
            assert_eq!(values(unit, key), [want], "{key}");
        }
        assert_eq!(values(unit, "ExecStartPre"), ROOT_STEPS);
        for (key, _) in settings(unit) {
            let other = key.starts_with("Exec") && !["ExecStart", "ExecStartPre"].contains(&key);
            let widens = ["SupplementaryGroups", "EnvironmentFile"];
            assert!(!other && !widens.contains(&key), "{key}");
        }
        let hidden = |unit| -> std::collections::BTreeSet<&str> {
            let paths = values(unit, "InaccessiblePaths").into_iter();
            paths.flat_map(str::split_whitespace).collect()
        };
        let (its, controller_s) = (hidden(unit), hidden(controller));
        assert!(controller_s.is_subset(&its), "{controller_s:?}");
        for p in [
            "-/var/lib/torngat-controller",
            "-/run/torngat",
            "-/dev/shm",
            "-/dev/mqueue",
        ] {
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

    /// S8-N2 (#144 S2-8b, fails first: no such step): the liveness stream's directory, and since #571
    /// the consoles', are made by the root steps of the serving program's unit, with the owner, group
    /// and mode the program checks before it binds, where it binds on a node ([`bind_heard`],
    /// [`bind_consoles`]), in a directory of root's
    /// that the controller program's unit makes first (GNU `install -d` follows a link: with the
    /// parent root's only root can put one there). The sandbox opens those directories only, marked
    /// `-`: systemd sets up the namespace for the root step too, before the directory is there
    /// (status 226 otherwise, measured on systemd 257 for the controller program's).
    #[test]
    fn the_liveness_directory_is_made_by_root() {
        use crate::seam_sockets::{CONSOLES, HEARD, SCHEDULING_USER, SEAM_DIR, TENANT_USER};
        let unit = include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-serve.service"
        );
        let controller = include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller.service"
        );
        let mode = format!("{:o}", torngat_seam::server::DIRECTORY_MODE);
        let (heard, consoles) = (
            format!("{SEAM_DIR}/{HEARD}"),
            format!("{SEAM_DIR}/{CONSOLES}"),
        );
        let step = |group, dir: &str| {
            format!("+/usr/bin/install -d -m {mode} -o {SERVING_USER} -g {group} {dir}")
        };
        let steps = [
            step(SCHEDULING_USER, &heard),
            format!("-{}", step(TENANT_USER, &consoles)),
        ];
        assert_eq!(values(unit, "ExecStartPre"), steps);
        assert_eq!(steps, ROOT_STEPS);
        assert_eq!(values(unit, "User"), [SERVING_USER]);
        let writes = format!("-{heard} -{consoles}");
        assert_eq!(values(unit, "ReadWritePaths"), [writes]);
        assert_eq!(values(unit, "ReadOnlyPaths"), ["/run"]);
        // The parent: root's, made by the unit this one starts after.
        let parent = format!("+/usr/bin/install -d -m 0755 -o root -g root {SEAM_DIR}");
        assert_eq!(values(controller, "ExecStartPre")[0], parent);
        let after = values(unit, "After");
        assert!(
            after[0]
                .split(' ')
                .any(|u| u == "torngat-controller.service")
        );
        let users = include_str!("../../../image/mkosi.extra/usr/lib/sysusers.d/torngat.conf");
        for user in [SERVING_USER, SCHEDULING_USER, TENANT_USER] {
            let made = format!("u! {user} ");
            assert!(users.lines().any(|l| l.starts_with(&made)), "{user}");
        }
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
                    "tls::listen_for_browsers(",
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
                // The customers' program's (#571), never the controller program's.
                ("tenant.rs".to_owned(), "api_listener("),
                ("tenant/browsers.rs".to_owned(), "api_listener("),
                // The program of the web interface's pages (#558), which has no part of the API.
                ("web.rs".to_owned(), "tls::listen_for_browsers("),
            ]
        );
    }
}
