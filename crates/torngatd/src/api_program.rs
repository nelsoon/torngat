//! What the two programs of the API ([`crate::platform`], the operators'; [`crate::tenant`], the
//! customers'; #571) share: a listener of the API, their image uploads, and how they follow the leader.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use torngat_apiserver::places::Places;
use torngat_apiserver::routes::Side;
use torngat_apiserver::{
    AppState, CustomersApi, Listener, ServeError, serve_customers_until, serve_tls_until,
};
use torngat_controller::tls::{self, Clients, api_incoming_of};
use torngat_controller::{CertSlot, STOP_GRACE, Stop};
use torngat_members::leader::{
    CONFIRM_APPLY, CONFIRM_EVERY, CONFIRM_QUORUM, Current, FOLLOW_EVERY, confirm_lead,
    follow_leader,
};
use torngat_seam::client::Client;

use crate::Res;

/// Image uploads, until their node has them: in the directory of the program that took them.
pub(crate) const UPLOADS_DIR: &str = "uploads";

/// Logs what an API's `places` held back ([`Places::log_every_minute`]).
pub(crate) async fn log_places(places: Places) -> String {
    places.log_every_minute().await;
    "the log of the API's requests at once stopped".into()
}

/// The uploads of the program whose directory is `data`, once the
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

/// Keeps `current` with the leader, or as the leader: both halves, since a program of the API has no
/// node index to record that `client`'s store was confirmed as the leader. A console of a leader cut off
/// from its quorum ends by it.
pub(crate) async fn follow(client: Client, current: Current) -> String {
    let confirm = || client.confirm_leader_index_within(CONFIRM_QUORUM, CONFIRM_APPLY);
    tokio::select! {
        () = follow_leader(current.clone(), FOLLOW_EVERY) => {}
        () = confirm_lead(current, CONFIRM_EVERY, confirm) => {}
    }
    "following the leader stopped".into()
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
