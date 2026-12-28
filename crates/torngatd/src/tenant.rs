//! The customers' program (#571): `torngatd tenant`, run by `torngat-controller-tenant.service` as
//! the user `torngat-tenant`, never as root. It is the customers' API: what reads customers' requests
//! and tokens holds no link to a node, no operation of an administrator and no key but its own
//! server's.
//!
//! On a controller it has the customers' two listeners, under `api.torngat`; its own handle at the
//! controller program ([`Caller::Tenant`], under the customers' lists); the uploads of projects'
//! images, with their clean-up, given to the serving program on a socket this program binds
//! ([`torngat_seam::channel::uploads`], [`bind_uploads`]), which nodes read them through. A console
//! it asks of the serving program, which holds the nodes' links ([`Consoles::by_channel`]). Its wipe
//! is [`crate::serve_wipe::wipe_tenant`].
//!
//! Its network listeners alone take the credentials of organizations: people's sessions, a provider's
//! token for one, and service accounts' keys; the one for browsers ([`browsers`]), which is there with a
//! web interface alone, a session in its cookie and nothing else of them. It fetches the keys of organizations' identity providers
//! itself, from public addresses alone ([`ProviderKeys`]). The one on loopback takes administrators'
//! keys, as the operators' do.
//!
//! It lives as long as one run of its controller program, as the serving program does: until that
//! one answered its first `Describe` it opens nothing else, and it waits for good on a member without
//! the controller's services (such a member has no customers' API). It ends, with a failure its unit
//! starts again, when it cannot start, on a fault of its client and when any of its tasks ends: a
//! listener that cannot be opened, or is no longer served, among them. It opens its listeners last.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use torngat_apiserver::places::Places;
use torngat_apiserver::routes::Side;
use torngat_apiserver::web::WebInterface;
use torngat_apiserver::{AppState, Consoles, Customers, CustomersApi, Formulas, Listener, SignIns};
use torngat_controller::uploads::{UPLOADS_EVERY, run_for_projects};
use torngat_controller::{CertSlot, Stop};
use torngat_members::leader::{
    CONFIRM_APPLY, CONFIRM_EVERY, CONFIRM_QUORUM, Current, FOLLOW_EVERY, Leader, confirm_lead,
    follow_leader,
};
use torngat_oidc::ProviderKeys;
use torngat_pki::ServerRole;
use torngat_seam::channel::{CONSOLE_SOCKET, consoles, uploads::Server};
use torngat_seam::client::Client;
use torngat_seam::{Caller, Seam};

use crate::seam_sockets::{
    CONSOLES, Reach, SERVING_USER, TENANT, TENANT_USER, bind_uploads, channel, fault,
};
use crate::serve::{Running, Serves, TLS_DIR, api_listener, live, log_places};
use crate::sites::{Certificate, Names};
use crate::{Res, certs};

mod browsers;
use browsers::Browsers;

/// Its state directory on a node.
pub(crate) const DATA: &str = "/var/lib/torngat-controller-tenant";

/// The refusal of a second program (or its wipe) on a directory held.
pub(crate) const BUSY: &str = "a customers' program is running on this state directory (stop it \
                    first: `systemctl stop torngat-controller-tenant`)";

/// The sockets of the formula program's two units on a node, for custom limits
/// (`torngat-formulas.service`) and for conditions (`torngat-formulas-conditions.service`), each in a
/// directory that only this program's user can enter.
const FORMULAS: [&str; 2] = [
    "/run/torngat-formulas/s",
    "/run/torngat-formulas-conditions/s",
];

/// The flags of its listeners.
pub(crate) const FLAGS: [&str; 2] = ["--api", "--api-tls"];

/// How often it says that it waits for its controller program: for good on a member that does not
/// run the controller's services.
const WAIT_SAID_EVERY: Duration = Duration::from_secs(60 * 60);

/// `torngatd tenant`'s arguments.
pub(crate) struct Args {
    /// Its state directory.
    pub data: PathBuf,
    /// The customers' API's two listeners: on loopback and on the network.
    pub api: SocketAddr,
    pub api_tls: SocketAddr,
    /// Its listener for browsers.
    pub api_browsers: SocketAddr,
    /// What the operator gives for browsers ([`crate::sites`]).
    pub sites: PathBuf,
    /// Child form (tests): it ends when its standard input closes, the agent that started it
    /// gone.
    pub with_parent: bool,
    /// Child form: the directory its controller program binds its sockets in (`--seam-dir`), run
    /// by its own user. `None`: a node.
    pub seam_dir: Option<PathBuf>,
    /// Tests only: where every identity provider is, whatever its name.
    #[cfg(feature = "test-util")]
    pub providers_at: Option<SocketAddr>,
}

type Web = (WebInterface, Certificate);

impl Args {
    /// What fetches the keys of organizations' identity providers: from public addresses alone.
    fn provider_keys(&self) -> ProviderKeys {
        #[cfg(feature = "test-util")]
        if let Some(at) = self.providers_at {
            return ProviderKeys::all_at(at);
        }
        ProviderKeys::new()
    }

    /// The formula program's sockets: in the child form, where a test can put them. They need not be
    /// there: what asks one is then refused.
    fn formulas(&self) -> Formulas {
        let [limits, conditions] = match &self.seam_dir {
            Some(dir) => ["formulas", "formulas-conditions"].map(|name| dir.join(name)),
            None => FORMULAS.map(PathBuf::from),
        };
        Formulas::at(limits, conditions)
    }

    /// The web interface, if this installation has one, and the certificate of its API.
    fn web(&self) -> Res<Option<Web>> {
        let Some(names) = Names::read(&self.sites)? else {
            return Ok(None);
        };
        let certificate = Certificate::of_the_api(&self.sites, &names);
        let pages = WebInterface::new(names.application, names.sign_in, names.api)?;
        Ok(Some((pages, certificate)))
    }
}

/// Makes the process not dumpable, then refuses root, as the other programs do.
fn refuse_root() -> Res<()> {
    crate::program::not_dumpable("customers'")?;
    crate::program::never_root(rustix::process::geteuid(), "customers'", TENANT_USER)
}

/// `torngatd tenant`.
pub(crate) async fn tenant(a: Args) -> Res<()> {
    refuse_root()?;
    // A mistake of the operator's in what is for browsers alone does not take the API from programs.
    let web = a.web().unwrap_or_else(|error| {
        tracing::error!(%error, "browsers are not served: put it right and start this program again");
        None
    });
    if a.with_parent {
        crate::program::exit_with_parent();
    }
    // Made by systemd (`StateDirectory=`, 0700) on a node; by itself in the child form.
    crate::private_dir(&a.data)?;
    let _running = crate::hold(&a.data, BUSY)?;
    live(start(a, web), "the customers' program").await
}

/// Waits for its controller program, then starts what that program's run is for.
async fn start(a: Args, web: Option<Web>) -> Res<Running> {
    let reach = Reach::of(a.seam_dir.clone())?;
    let client = reach
        .connect(TENANT, Caller::Tenant, WAIT_SAID_EVERY)
        .await?;
    let running = services(&a, web, client).await?;
    tracing::info!(api = %a.api, api_tls = %a.api_tls,
        "torngatd customers' program: connected, serving customers");
    Ok(running)
}

/// The customers' API on `client`'s store. An error is why it could not start.
async fn services(a: &Args, web: Option<Web>, client: Client) -> Res<Running> {
    let test = a.seam_dir.as_deref();
    let ca_der = certs::leaf(client.ca_certificate_pem().as_bytes())?;
    let tls = a.data.join(TLS_DIR);
    crate::private_dir(&tls)?;
    certs::drop_other_clusters(&tls, &ca_der)?;
    let uploads = crate::serve::uploads(&a.data).await?;
    if let Some(warning) = crate::api_tls_warning(a.api_tls, client.peer_address()) {
        tracing::warn!(api_tls = %a.api_tls, "{warning}");
    }
    let seam = Seam::connected(client.clone());
    let current = Current::new(client.clone());
    current.read_from(Arc::new(client.clone()));

    // As the serving program's: made if missing, renewed first if due.
    let now = time::OffsetDateTime::now_utc();
    let asker = certs::Asker::on_handle(seam.clone(), ca_der.clone());
    certs::finish(&tls, ServerRole::Api, &asker, now).await?;
    let cert = certs::ServerCert::load_or_issue(&tls, ServerRole::Api, &asker, now).await?;
    let slot = cert.slot()?;

    let finished = bind_uploads(test)?;
    let nodes = channel(test, CONSOLES, CONSOLE_SOCKET, SERVING_USER)?;
    let places = Places::default();
    let state = AppState::customers(Customers {
        seam: seam.clone(),
        ca_hash: torngat_pki::CaHash::of(&ca_der),
        cluster: client.cluster(),
        uploads: uploads.clone(),
        consoles: Consoles::by_channel(consoles::Client::new(&nodes)),
        leader: Leader::new(client.clone(), client.records()),
        current: current.clone(),
        places: places.clone(),
        formulas: a.formulas(),
    })?;
    let (stop, stopped) = Stop::new();
    let keys = a.provider_keys();
    let (web, certificate) = web.unzip();
    let customers = CustomersApi::new(state.clone(), SignIns { keys, web });
    let api = api_listeners((a.api, a.api_tls), &customers, &slot, &state, &stopped)?;

    let mut listeners = JoinSet::new();
    let mut tasks = JoinSet::new();
    listeners.spawn(async move { format!("API stopped: {:?}", api.await) });
    if let Some(certificate) = certificate {
        let browsers = Browsers {
            at: a.api_browsers,
            api: customers,
            certificate,
            state: state.clone(),
            current: current.clone(),
        };
        let stopped = stopped.clone();
        listeners.spawn(async move {
            browsers.run(stopped).await;
            "the listener for browsers stopped".into()
        });
    }
    let finished = Server::new(uploads.clone()).serve(finished, stopped.requested());
    listeners.spawn(async move { format!("the uploads' socket stopped: {:?}", finished.await) });
    tasks.spawn(log_places(places));
    tasks.spawn(fault(client.clone()));
    // Only now, with the listeners open.
    let (serves, said) = tokio::sync::watch::channel(true);
    let says = client.clone();
    tasks.spawn(async move {
        let _serves = serves;
        crate::serve::kept_open("the state", || says.report_customers(said.clone())).await
    });
    tasks.spawn(follow(client, current.clone()));
    let renewer = certs::Renewer {
        certs: vec![(cert, slot)],
        dir: tls,
        asker,
    };
    tasks.spawn(async move {
        renewer.run().await;
        "certificate renewal stopped".into()
    });
    tasks.spawn(async move {
        run_for_projects(seam, current, uploads, UPLOADS_EVERY).await;
        "upload clean-up stopped".into()
    });
    Ok(Running {
        listeners,
        tasks,
        stop,
    })
}

/// Keeps `current` with the leader, or as the leader: both halves, since this program has no node
/// index to record that `client`'s store was confirmed as the leader. A console of a leader cut off
/// from its quorum ends by it.
async fn follow(client: Client, current: Current) -> String {
    let confirm = || client.confirm_leader_index_within(CONFIRM_QUORUM, CONFIRM_APPLY);
    tokio::select! {
        () = follow_leader(current.clone(), FOLLOW_EVERY) => {}
        () = confirm_lead(current, CONFIRM_EVERY, confirm) => {}
    }
    "following the leader stopped".into()
}

/// The customers' API's two listeners, opened now at `loopback` and `network`, presenting `slot`,
/// and the router of `state` served on both once the future it gives runs: an error when one of
/// them ends, `Ok` after `stop`, once the requests under way are answered or `STOP_GRACE` later.
fn api_listeners(
    (loopback, network): (SocketAddr, SocketAddr),
    customers: &CustomersApi,
    slot: &Arc<CertSlot>,
    state: &AppState,
    stop: &Stop,
) -> Res<impl Future<Output = Result<(), String>> + Send + 'static> {
    let open = |addr, serves| api_listener(addr, serves, slot.clone(), state.clone(), stop.clone());
    let by_admin_key = Serves::AdministratorKeys(Side::Tenant, Listener::Loopback);
    let local = open(loopback, by_admin_key)?;
    let network = open(network, Serves::Customers(customers.clone()))?;
    Ok(async move { tokio::try_join!(local, network).map(drop) })
}

#[cfg(test)]
mod tests;
