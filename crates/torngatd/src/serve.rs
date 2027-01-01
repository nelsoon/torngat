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
//!   start that cannot bind it fails, and once it ends the program ends.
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
use torngat_seam::{Caller, InstancesByNode, Seam, channel, heard};
use torngat_store::StoreError;
use uuid::Uuid;

use crate::seam_sockets::{
    Reach, SERVE, SERVING_USER, TENANT_UPLOADS, TENANT_USER, bind_consoles, bind_heard, fault,
    keep_consoles,
};
use crate::standby_api::{At, Certs, Failure, Files, LISTEN_RETRY};
use crate::{Addresses, Res, certs, standby_api};

/// How long its stop may take before it ends anyway: the listeners and the local sockets' servers
/// give what is in progress `STOP_GRACE` (1 s), at the same time. Its unit's `TimeoutStopSec=` is past it and, with the controller program's own stop,
/// within the agent's (`the_stop_fits_in_the_units_stop_timeout`).
pub(crate) const STOP_LIMIT: Duration = Duration::from_secs(5);

/// How often it says that it waits for its controller program: for good on a member that does not
/// run the controller's services.
const WAIT_SAID_EVERY: Duration = Duration::from_secs(60 * 60);

/// The wait before a relay or a state call that ended without a fault is opened again.
const REOPEN: Duration = Duration::from_secs(1);
/// How long its start waits for the first read of the member records.
const FIRST_READ: Duration = Duration::from_secs(5);
/// The wait before the member records are read again after a read that failed.
const READ_AGAIN: Duration = Duration::from_secs(1);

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
    forget_the_api(&a.data)?;
    // Beside the start, which does not wait for it, nor a stop: they can be many GB, and a member
    // without the controller's services never gets past the next step.
    let data = a.data.clone();
    tokio::task::spawn_blocking(move || forget_the_uploads(&data));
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

    let places = Places::operators();
    let operators = AppState {
        consoles: consoles(serving.links.clone()),
        leader: serving.leader.clone(),
        current: serving.current.clone(),
        on_nodes: serving.on_nodes.clone(),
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
    let stream = heard::Server::new(Arc::new(table));
    let stream = stream.serve(heard_socket, stopped.clone().requested());
    listeners.spawn(async move { format!("liveness stream stopped: {:?}", stream.await) });
    for side in [Side::Customers, Side::Operators] {
        let consoles = Consoles::new(side, serving.seam.clone(), serving.links.clone());
        let seam_dir = a.seam_dir.clone();
        let on_nodes = serving.on_nodes.clone();
        listeners.spawn(serve_consoles(
            side,
            consoles,
            on_nodes,
            seam_dir,
            stopped.clone(),
        ));
    }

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
    let (kv, current) = (serving.seam.clone(), serving.current.clone());
    tasks.spawn(async move {
        let every = torngat_controller::uploads::UPLOADS_EVERY;
        torngat_controller::uploads::run(kv, current, uploads, every).await;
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

/// Serves the consoles of `side` to that side's program until `stop` ([`keep_consoles`]), and to the
/// operators' what `on_nodes` tells.
async fn serve_consoles(
    side: Side,
    consoles: Arc<Consoles>,
    on_nodes: InstancesByNode,
    seam_dir: Option<PathBuf>,
    stop: Stop,
) -> String {
    let stopped = stop.clone();
    let serve = move |socket| {
        let server = channel::consoles::Server::new(consoles.clone());
        let server = match side {
            Side::Operators => server.with_on_nodes(on_nodes.clone()),
            Side::Customers => server,
        };
        let served = server.serve(socket, stopped.clone().requested());
        async move { served.await.map_err(|e| e.to_string()) }
    };
    let dir = seam_dir.as_deref();
    keep_consoles(
        dir,
        side,
        bind_consoles(dir, side),
        LISTEN_RETRY,
        stop,
        serve,
    )
    .await;
    "a consoles' socket stopped".into()
}

/// Removes from `data` the keys of the two certificates this program had there before the API moved
/// into programs of its own (#571), with which nothing serves here any more. Before its controller
/// program answers, as on a member without the controller's services none does.
fn forget_the_api(data: &Path) -> Res<()> {
    for role in [ServerRole::Api, ServerRole::Platform] {
        certs::remove(&data.join(TLS_DIR), role)?;
    }
    Ok(())
}

/// Removes from `data` the image uploads of that time, which nothing reads, as far as they can be.
/// What cannot (a disk mounted there) is said, and stops nothing.
fn forget_the_uploads(data: &Path) {
    let uploads = data.join(UPLOADS_DIR);
    if !crate::may_exist(&uploads) {
        return;
    }
    match crate::serve_wipe::remove_what_can(&uploads) {
        Ok(()) => tracing::info!(dir = %uploads.display(),
            "the image uploads are removed: the programs of the API have their own"),
        Err(e) => tracing::warn!(error = %e, dir = %uploads.display(),
            "the image uploads of the version before are not removed whole: nothing reads them (a \
             disk mounted there has to be unmounted)"),
    }
}

/// Where the uploads of images are read from: the sockets of the two programs of the API.
fn finished_uploads(test: Option<&Path>) -> Res<FinishedUploads> {
    let of = |dir, user| {
        let config = crate::seam_sockets::channel(test, dir, channel::UPLOADS_SOCKET, user)?;
        Res::Ok(channel::uploads::Reader::new(&config))
    };
    let customers = of(TENANT_UPLOADS, TENANT_USER)?;
    Ok(FinishedUploads::new(
        customers,
        of(PLATFORM_UPLOADS, PLATFORM_USER)?,
    ))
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
        // The last two: a key's write that was cut.
        let all = [
            "api.key",
            "api.pem",
            "platform-api.key",
            "platform-api.pem",
            "api.key.tmp",
            "platform-api.key.tmp",
        ];
        let alone = all.chunks(1);
        for old in alone.chain([&all[..], &[]]) {
            let data = tempfile::tempdir().unwrap();
            let dir = data.path().join(TLS_DIR);
            std::fs::create_dir(&dir).unwrap();
            for f in ["platform-api.key", "controller.key"].iter().chain(old) {
                std::fs::write(dir.join(f), "a key").unwrap();
            }
            let uploads = data.path().join(UPLOADS_DIR);
            if !old.is_empty() {
                std::fs::create_dir_all(uploads.join("an-image")).unwrap();
                std::fs::write(uploads.join("an-image/part"), "bytes").unwrap();
            }
            forget_the_api(data.path()).unwrap();
            forget_the_uploads(data.path());
            let left = std::fs::read_dir(&dir).unwrap();
            let mut left: Vec<_> = left.map(|f| f.unwrap().file_name()).collect();
            left.sort();
            assert_eq!(left, ["controller.key", "platform-api.key"], "{old:?}");
        }
        // A first start, with nothing there yet: nothing is made either.
        let data = tempfile::tempdir().unwrap();
        forget_the_api(data.path()).unwrap();
        forget_the_uploads(data.path());
        assert_eq!(std::fs::read_dir(data.path()).unwrap().count(), 0);
    }

    /// #571: the removal of the uploads, which can be many GB, is off the program's threads and is
    /// waited for by nothing, and begins before the program waits for its controller program. A scan
    /// of the source.
    #[test]
    fn the_old_uploads_hold_up_neither_the_start_nor_the_stop() {
        let code = include_str!("serve.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        let at = |s: &str| code.find(s).expect(s);
        let removes = at("    tokio::task::spawn_blocking(move || forget_the_uploads(&data));");
        assert!(at("    forget_the_api(&a.data)?;") < removes && removes < at(".connect(SERVE,"));
        assert_eq!(code.matches("forget_the_uploads(").count(), 2);
    }

    /// #571: uploads that cannot be removed, as those of a disk mounted there, do not keep this
    /// program from starting: nodes need it. The old keys are gone all the same, and the uploads that
    /// can be (fails first: the first that could not ended it).
    #[test]
    fn uploads_that_cannot_be_removed_stop_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let data = tempfile::tempdir().unwrap();
        let (tls, uploads) = (data.path().join(TLS_DIR), data.path().join(UPLOADS_DIR));
        for d in [&tls, &uploads] {
            std::fs::create_dir(d).unwrap();
        }
        let key = tls.join("platform-api.key");
        std::fs::write(&key, "a key").unwrap();
        std::fs::write(uploads.join("a-file"), "bytes").unwrap();
        let mode = |d: &Path, m| std::fs::set_permissions(d, std::fs::Permissions::from_mode(m));
        mode(&uploads, 0o500).unwrap();
        forget_the_api(data.path()).unwrap();
        forget_the_uploads(data.path());
        mode(&uploads, 0o700).unwrap();
        assert!(uploads.join("a-file").exists() && !key.exists());

        // One that stays among others, and one that cannot be read but is empty.
        for d in ["a", "kept", "z", "lost+found"] {
            std::fs::create_dir(uploads.join(d)).unwrap();
        }
        for d in ["a", "kept", "z"] {
            std::fs::write(uploads.join(d).join("part"), "bytes").unwrap();
        }
        mode(&uploads.join("kept"), 0o500).unwrap();
        mode(&uploads.join("lost+found"), 0).unwrap();
        forget_the_uploads(data.path());
        mode(&uploads.join("kept"), 0o700).unwrap();
        let left = std::fs::read_dir(&uploads).unwrap();
        let left: Vec<_> = left.map(|f| f.unwrap().file_name()).collect();
        assert_eq!(left, ["kept"]);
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
        let table = Arc::new(table);
        // The table itself tells a gap: under load the listener is also blind for its own reasons
        // (its last message too old), which begin and end no gap of the serving socket.
        let tells = || torngat_seam::heard::Table::since(&*table).is_some();
        let mut server = HeardOverSocket::new(table.clone(), torngat_seam::heard::TIMING);
        server.start();
        let l = torngat_seam::heard::Listener::start(server.config());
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
        let mut server = HeardOverSocket::new(table.clone(), heard::TIMING);
        server.start();
        let l = heard::Listener::start(server.config());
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
    /// and those of the consoles (#571), for the operators' program and for the customers', which an
    /// older base image without that user goes without (`-`).
    const ROOT_STEPS: [&str; 3] = [
        "+/usr/bin/install -d -m 2750 -o torngat-serving -g torngat-scheduling \
         /run/torngat-controller/heard",
        "+/usr/bin/install -d -m 2750 -o torngat-serving -g torngat-platform \
         /run/torngat-controller/console-platform",
        "-+/usr/bin/install -d -m 2750 -o torngat-serving -g torngat-tenant \
         /run/torngat-controller/console",
    ];

    /// S6-N1 (#144 S2-6e): its unit runs it as its own user, with no capability, three root steps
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
        use crate::seam_sockets::{
            CONSOLES, HEARD, PLATFORM_CONSOLES, PLATFORM_USER, SCHEDULING_USER, SEAM_DIR,
            TENANT_USER,
        };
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
        let operators = format!("{SEAM_DIR}/{PLATFORM_CONSOLES}");
        let steps = [
            step(SCHEDULING_USER, &heard),
            step(PLATFORM_USER, &operators),
            format!("-{}", step(TENANT_USER, &consoles)),
        ];
        assert_eq!(values(unit, "ExecStartPre"), steps);
        assert_eq!(steps, ROOT_STEPS);
        assert_eq!(values(unit, "User"), [SERVING_USER]);
        let writes = format!("-{heard} -{operators} -{consoles}");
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
        for user in [SERVING_USER, SCHEDULING_USER, PLATFORM_USER, TENANT_USER] {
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
