//! The operators' program (#571): `torngatd platform`, run by `torngat-controller-platform.service`
//! as the user `torngat-platform`, never as root. It is the operators' API, on every member of the
//! store: what does an administrator's operations holds no link to a node and no volume key, and what
//! nodes reach does none of them.
//!
//! It has the operators' two listeners, on loopback and on the network, under `platform.torngat`,
//! kept up beside each other ([`crate::standby_api`]); and its own handle at the controller program
//! ([`Caller::Platform`], under the operators' lists). It holds one private key, its certificate's. Its
//! wipe is [`crate::serve_wipe::wipe_platform`].
//!
//! - **On a controller** ([`services`]): the operators' routes; the uploads of the platform's images
//!   and of `system`'s projects, with their clean-up, given to the serving program on a socket this
//!   program binds ([`bind_uploads`]), which nodes read them through; the platform's own organization
//!   (#553), made while this controller leads. A console it asks of the serving program, which holds
//!   the nodes' links ([`Consoles::of_operators`]), and there too which instances are on a node
//!   ([`on_nodes::Client`]).
//! - **On a member without the controller's services** ([`without_services`]): its version, and
//!   everything else sent to the leader.
//!
//! It lives as long as one run of its controller program, as the serving program does: until that
//! one answered its first `Describe` it opens nothing but its directory's lock. It ends, with a
//! failure its unit starts again, when it cannot start, on a fault of its client and when any of its
//! tasks ends. A listener that cannot be opened is no such end: it is tried again.
//!
//! What it knows of the members comes from their records, read behind the leader ([`Members`]).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinSet;
use torngat_apiserver::places::Places;
use torngat_apiserver::{AppState, Consoles, Operators, Runs};
use torngat_controller::Stop;
use torngat_controller::uploads::{UPLOADS_EVERY, run};
use torngat_members::leader::{Current, FOLLOW_EVERY, Leader, Leading, follow_leader};
use torngat_pki::ServerRole;
use torngat_seam::channel::{CONSOLE_SOCKET, consoles, on_nodes, uploads::Server};
use torngat_seam::client::Client;
use torngat_seam::{Caller, Mode, Seam};
use torngat_uploads::Uploads;

use crate::api_program::{follow, log_places, uploads};
use crate::known_members::{FIRST_READ, Members};
use crate::seam_sockets::{
    PLATFORM, PLATFORM_CONSOLES, PLATFORM_UPLOADS, PLATFORM_USER, Reach, SERVING_USER,
    bind_uploads, channel, fault,
};
use crate::serve::{Running, TLS_DIR, live};
use crate::standby_api::{At, Certs, Failure, Files, LISTEN_RETRY};
use crate::{Res, certs, standby_api};

/// Its state directory on a node.
pub(crate) const DATA: &str = "/var/lib/torngat-controller-platform";

/// The flags of its two listeners.
pub(crate) const FLAGS: [&str; 2] = ["--platform-api", "--platform-api-tls"];

/// The refusal of a second program (or its wipe) on a directory held.
pub(crate) const BUSY: &str = "an operators' program is running on this state directory (stop it \
                    first: `systemctl stop torngat-controller-platform`)";

/// How often it says that it waits for its controller program: for good on a member that does not
/// run the controller's services.
const WAIT_SAID_EVERY: Duration = Duration::from_secs(60 * 60);

/// `torngatd platform`'s arguments.
pub(crate) struct Args {
    /// Its state directory.
    pub data: PathBuf,
    /// The operators' API's loopback listener.
    pub api: SocketAddr,
    /// Its network one; `None`: this member's peer address ([`crate::platform_address`]).
    pub api_tls: Option<SocketAddr>,
    /// Child form (tests): it ends when its standard input closes, the agent that started it
    /// gone.
    pub with_parent: bool,
    /// Child form: the directory its controller program binds its sockets in (`--seam-dir`), run
    /// by its own user. `None`: a node.
    pub seam_dir: Option<PathBuf>,
}

/// Makes the process not dumpable, then refuses root, as the other programs do.
fn refuse_root() -> Res<()> {
    crate::program::not_dumpable("operators'")?;
    crate::program::never_root(rustix::process::geteuid(), "operators'", PLATFORM_USER)
}

/// `torngatd platform`.
pub(crate) async fn platform(a: Args) -> Res<()> {
    refuse_root()?;
    if a.with_parent {
        crate::program::exit_with_parent();
    }
    // Made by systemd (`StateDirectory=`, 0700) on a node; by itself in the child form.
    crate::private_dir(&a.data)?;
    let _running = crate::hold(&a.data, BUSY)?;
    live(start(a), "the operators' program").await
}

/// Waits for its controller program, then starts what that program's run is for.
pub(crate) async fn start(a: Args) -> Res<Running> {
    let client = Reach::of(a.seam_dir.clone())?
        .connect(PLATFORM, Caller::Platform, WAIT_SAID_EVERY)
        .await?;
    let mode = client.mode();
    let running = match mode {
        Mode::Services => services(&a, client).await?,
        Mode::NoServices => without_services(&a, client)?,
    };
    tracing::info!(
        ?mode,
        "torngatd operators' program: connected, serving operators"
    );
    Ok(running)
}

/// What both forms have of the operators' API on `client`'s store.
struct Common {
    ca_der: Vec<u8>,
    /// Its certificate's directory, without a pair of another cluster.
    tls: PathBuf,
    seam: Seam,
    leader: Leader,
    current: Current,
    places: Places,
}

impl Common {
    fn new(a: &Args, client: &Client) -> Res<Self> {
        let ca_der = certs::leaf(client.ca_certificate_pem().as_bytes())?;
        let tls = a.data.join(TLS_DIR);
        crate::private_dir(&tls)?;
        certs::drop_other_clusters(&tls, &ca_der)?;
        let current = Current::new(client.clone());
        current.read_from(Arc::new(client.clone()));
        Ok(Self {
            ca_der,
            tls,
            seam: Seam::connected(client.clone()),
            leader: Leader::new(client.clone(), client.records()),
            current,
            places: Places::operators(),
        })
    }

    /// The API's state, `test`: where the channel's sockets are in the child form.
    fn state(
        &self,
        client: &Client,
        test: Option<&Path>,
        runs: Runs,
        uploads: Option<Uploads>,
    ) -> Res<AppState> {
        let nodes = channel(test, PLATFORM_CONSOLES, CONSOLE_SOCKET, SERVING_USER)?;
        let consoles = consoles::Client::new(&nodes);
        Ok(AppState::operators(Operators {
            seam: self.seam.clone(),
            ca_hash: torngat_pki::CaHash::of(&self.ca_der),
            cluster: client.cluster(),
            uploads,
            on_nodes: on_nodes::Client::beside(&consoles).tells(),
            consoles: Consoles::of_operators(consoles),
            leader: self.leader.clone(),
            current: self.current.clone(),
            runs,
            places: self.places.clone(),
        })?)
    }
}

/// Mode services: the operators' API of a controller. An error is why it could not start.
async fn services(a: &Args, client: Client) -> Res<Running> {
    let test = a.seam_dir.as_deref();
    let api = Common::new(a, &client)?;
    let uploads = uploads(&a.data).await?;
    let members = Members::default();
    if let Err(e) = members.read(&client, FIRST_READ).await {
        tracing::warn!(error = %e,
            "cannot read the member records yet: the network listener's address is not checked \
             against this member's");
    }

    // Made if missing, renewed first if due: a certificate without its key or a bad file stops the
    // start, as the API has no plain HTTP to fall back to.
    let now = time::OffsetDateTime::now_utc();
    let asker = certs::Asker::on_handle(api.seam.clone(), api.ca_der.clone());
    certs::finish(&api.tls, ServerRole::Platform, &asker, now).await?;
    let cert =
        certs::ServerCert::load_or_issue(&api.tls, ServerRole::Platform, &asker, now).await?;
    let slot = cert.slot()?;

    let finished = bind_uploads(test, PLATFORM_UPLOADS)?;
    let state = api.state(&client, test, Runs::Services, Some(uploads.clone()))?;
    let (stop, stopped) = Stop::new();
    let mut listeners = JoinSet::new();
    let mut tasks = JoinSet::new();
    let kept = standby_api::serve(
        listens_at(a, &members, &client),
        state,
        slot.clone(),
        stopped.clone(),
    );
    listeners.spawn(async move {
        kept.await;
        "operators' API stopped".into()
    });
    let finished = Server::new(uploads.clone()).serve(finished, stopped.requested());
    listeners.spawn(async move { format!("the uploads' socket stopped: {:?}", finished.await) });

    let Common {
        tls,
        seam,
        leader,
        current,
        places,
        ..
    } = api;
    tasks.spawn(log_places(places));
    tasks.spawn(fault(client.clone()));
    tasks.spawn(follow(client.clone(), current.clone()));
    tasks.spawn(follow_members(members, client));
    let renewer = certs::Renewer {
        certs: vec![(cert, slot)],
        dir: tls,
        asker,
    };
    tasks.spawn(async move {
        renewer.run().await;
        "certificate renewal stopped".into()
    });
    // The platform's own organization (#553), on a cluster set up before there was one.
    let kv = seam.clone();
    tasks.spawn(async move {
        let leads = || leader.leading() == Leading::Me;
        let every = torngat_apiserver::LOOK_EVERY;
        torngat_apiserver::ensure_while_leading(&kv, leads, every).await;
        std::future::pending().await
    });
    // Its own uploads, whether it leads or not (#443).
    tasks.spawn(async move {
        run(seam, current, uploads, UPLOADS_EVERY).await;
        "upload clean-up stopped".into()
    });
    Ok(Running {
        listeners,
        tasks,
        stop,
    })
}

/// Mode no services: the operators' API of a member that does not run the controller's services
/// ([`crate::standby_api`]), which sends the administrator to the leader. Its certificate is the
/// leader's, asked for through the controller program.
fn without_services(a: &Args, client: Client) -> Res<Running> {
    let api = Common::new(a, &client)?;
    let state = api.state(&client, a.seam_dir.as_deref(), Runs::NoServices, None)?;
    let members = Members::default();
    let (slot, held) = watch::channel(None);
    let (known, id) = (members.clone(), torngat_store::Leadership::id(&client));
    let (seam, current) = (api.seam, api.current);
    let asker = Certs {
        files: Files {
            dir: api.tls,
            ca_der: api.ca_der,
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
    let at = listens_at(a, &members, &client);
    let (stop, stopped) = Stop::new();
    let mut listeners = JoinSet::new();
    listeners.spawn(async move {
        standby_api::serve_once_held(at, state, held, stopped).await;
        "operators' API stopped".into()
    });
    let mut tasks = JoinSet::new();
    tasks.spawn(fault(client.clone()));
    // Not as the leader: it is none, whatever its replica takes itself for.
    tasks.spawn(async move {
        follow_leader(current, FOLLOW_EVERY).await;
        "following the leader stopped".into()
    });
    tasks.spawn(follow_members(members, client));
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

async fn follow_members(members: Members, client: Client) -> String {
    members.follow(client).await;
    "following the member records stopped".into()
}

/// Where this member's operators' API listens (#571): on the network at `--platform-api-tls`, else
/// at this member's peer address, port 8444, from its record as this program last read it behind
/// the leader, else as its controller program gave it (`Describe`), which needs no leader.
fn listens_at(a: &Args, members: &Members, client: &Client) -> At {
    let (members, client) = (members.clone(), client.clone());
    let peer = move || {
        members
            .own_address(&client)
            .or_else(|| client.peer_address())
    };
    let given = a.api_tls;
    if let Some(warning) = given.and_then(|g| crate::platform_api_tls_warning(g, peer())) {
        tracing::warn!("{warning}");
    }
    At {
        loopback: a.api,
        network: Arc::new(move || given.or_else(|| peer().map(crate::platform_address))),
        retry: LISTEN_RETRY,
    }
}

#[cfg(test)]
mod tests;
