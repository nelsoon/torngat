//! The operators' API's two listeners, kept up ([`serve`], #571), on every member; and their
//! certificate on a member that does not run the controller's services (#144 8c): a standby, or a
//! controller member before it holds the keys a leader needs. Such a member's serving program
//! ([`crate::serve`] in mode no services, #144 S2-6e) serves the operators' API alone, on the same
//! two listeners as a voter (loopback and network) and never the customers', with a certificate for
//! `platform.torngat` that the leader issued it, for a key it made and keeps: asked of its
//! controller program (`Server.Certificate`), which asks the leader on the member's peer connection
//! (`Cluster.IssueApiCertificate`, [`torngat_peer::api_cert`]). It answers only its version and
//! sends the administrator to the leader (or answers that none is known), whatever its replica
//! takes itself for ([`torngat_apiserver::Runs::NoServices`]); it never reports that it runs the
//! services, and runs no control and no join endpoint.
//!
//! - The key: `tls/platform-api.key` in the serving program's directory (PKCS#8 PEM, 0600), made
//!   once (P-256, as the controller certificate's, [`crate::promotion::key`]) and written before
//!   its request leaves the node. The chain: `tls/platform-api.pem`. A pair of another cluster is
//!   removed at start ([`crate::certs::drop_other_clusters`]).
//! - A chain is kept and presented only if its leaf has the profile of the operators' API's
//!   (`platform.torngat` alone, server authentication only), is for that key, is the cluster CA's
//!   and is valid now. A kept chain is served at start without asking anyone.
//! - Asked when there is none valid, and again once two thirds of its life have passed, looked at
//!   at start and each hour, only once its own record learns (`learner` or `ready`, as the
//!   member records say, Q69 b: the leader issues one only then; looked at every 5 s until
//!   then, so no request leaves while the record is `adding`).
//!   A renewed chain is written before it is presented. A failure waits one minute, doubling up
//!   to 16, each new reason logged once.
//! - A leader of a release before #571 answers with a certificate for `api.torngat`, which is not
//!   kept; one of a release before the call refuses it as unknown: no certificate (or the one held,
//!   kept while valid), asked again every minute, and said at `warn` once a minute.
//! - The listeners open only once a certificate is held. One that cannot be opened, or that ends,
//!   is tried again every 30 s, apart from the other, and logged once per change of what is wrong:
//!   the store, the peer listener, and on a voter the customers' API and the nodes' endpoints, run
//!   on whatever the operators' API does. A controller whose operators' network listener is not
//!   open says so in its log alone (its loopback listener serves meanwhile).
//! - Where the network one listens is asked at each try ([`At::network`]): a member whose address
//!   is not known yet opens it once it is. Nothing closes an open one for another address: a member
//!   record's address changes only while the member is being added
//!   (`torngat_members::set_address`), before it holds a certificate, or offline, with a new run of
//!   this program.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::Instant;
use torngat_apiserver::routes::Side;
use torngat_apiserver::{AppState, Listener};
use torngat_controller::{CertSlot, Stop};
use torngat_pki::ServerRole;
use zeroize::Zeroizing;

use crate::promotion::{FIRST_WAIT, LONGEST_WAIT};
use crate::{Res, certs};

/// The operators' API certificate's key (PEM, 0600) and chain (PEM), those of a voter's too: a
/// member that is promoted keeps its pair.
pub(crate) const KEY: &str = certs::files(ServerRole::Platform).1;
pub(crate) const CHAIN: &str = certs::files(ServerRole::Platform).0;
/// How often the certificate held is looked at for renewal.
const LOOK_EVERY: Duration = Duration::from_secs(3600);
/// How often a member whose own record does not learn yet (just joined) looks again: a read of its
/// replica's state, nothing asked of anyone.
const LEARNS_LOOK: Duration = Duration::from_secs(5);
/// How often a member whose leader does not know the call asks again, and says so.
const OLDER_LEADER_EVERY: Duration = Duration::from_secs(60);
/// How long the leader may take to answer.
pub(crate) const ASK_WAIT: Duration = Duration::from_secs(10);
/// The wait before a listener that could not open, or that ended, is tried again.
pub(crate) const LISTEN_RETRY: Duration = Duration::from_secs(30);

/// Says where a listener goes, at each try; `None` when that is not known now.
type Where = Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync>;

/// Where a member's operators' API listens (`torngatd serve`'s flags): the loopback address, the
/// network one, and how long it waits before it tries a
/// listener again.
#[derive(Clone)]
pub(crate) struct At {
    pub loopback: SocketAddr,
    pub network: Where,
    pub retry: Duration,
}

/// The leader's answer to a request for a certificate: `Server.Certificate` of the member's
/// controller program, which asks the leader on its peer connection, or a test's.
pub(crate) type Ask = Arc<
    dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = Result<String, Failure>> + Send>> + Send + Sync,
>;

/// Whether this member's own record learns (`learner` or `ready`), as the member records say.
pub(crate) type Learns = Arc<dyn Fn() -> bool + Send + Sync>;

/// The certificate's files and what checks a chain: the serving program's `tls/` directory and the
/// cluster CA's certificate (DER).
pub(crate) struct Files {
    pub dir: PathBuf,
    pub ca_der: Vec<u8>,
}

impl Files {
    /// The key (PEM): read, or made and written (0600) once. Its directory made if it is not
    /// there.
    pub(crate) fn key(&self) -> Res<Zeroizing<String>> {
        crate::private_dir(&self.dir)?;
        crate::promotion::key(&self.dir.join(KEY))
    }

    /// Whether `chain_pem` may be kept and presented for `key`: its leaf has the profile of the
    /// operators' API's, is for that key, is the cluster CA's and is valid at `now`. Its validity.
    pub(crate) fn check(
        &self,
        chain_pem: &[u8],
        key: &str,
        now: OffsetDateTime,
    ) -> Res<torngat_pki::Validity> {
        let leaf = torngat_pki::pem_certs(chain_pem)?
            .into_iter()
            .next()
            .ok_or("an empty API certificate chain")?;
        if !torngat_pki::member::is_platform_certificate(&leaf) {
            return Err(
                "not a certificate of the operators' API (platform.torngat, server authentication)"
                    .into(),
            );
        }
        let ours = torngat_pki::hex_sha256(&torngat_pki::ca::node_key_spki(key)?);
        if !torngat_pki::digest_eq(&torngat_pki::spki_sha256(&leaf)?, &ours) {
            return Err("an API certificate for another key than this member's".into());
        }
        if !torngat_pki::issued_by(&leaf, &self.ca_der) {
            return Err("an API certificate of another CA".into());
        }
        let v = torngat_pki::Validity::of(&leaf)?;
        if !v.contains(now) {
            return Err("an API certificate that is not valid now".into());
        }
        Ok(v)
    }

    /// The chain kept on disk, if [`Files::check`] takes it for `key` at `now`.
    pub(crate) fn kept(&self, key: &str, now: OffsetDateTime) -> Option<Vec<u8>> {
        let pem = std::fs::read(self.dir.join(CHAIN)).ok()?;
        self.check(&pem, key, now).ok().map(|_| pem)
    }

    /// Writes `chain_pem` once [`Files::check`] takes it for `key` at `now`.
    fn keep(&self, chain_pem: &[u8], key: &str, now: OffsetDateTime) -> Res<torngat_pki::Validity> {
        let v = self.check(chain_pem, key, now)?;
        crate::replace_private(&self.dir.join(CHAIN), chain_pem)?;
        Ok(v)
    }
}

/// Where an attempt got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// A valid certificate is presented, not due for renewal.
    Held,
    /// None is to be asked yet: this member's own record does not learn (yet).
    NotLearning,
}

/// Why an attempt failed.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The member taken for the leader does not know the call (an earlier release).
    OlderLeader,
    Other(String),
}

impl From<torngat_seam::OpError> for Failure {
    fn from(e: torngat_seam::OpError) -> Self {
        match e {
            torngat_seam::OpError::Unimplemented(_) => Self::OlderLeader,
            e => Self::Other(e.to_string()),
        }
    }
}

/// What the certificate loop says after an attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Say {
    Nothing,
    /// A reason not said since the last success.
    Failure(String),
    /// The leader is of an earlier release (at most once a minute).
    OlderLeader,
}

/// The waits and what is said between attempts (the module's documentation): a failure waits one
/// minute, doubling up to 16, each new reason said once; an older leader is asked again every
/// minute, no doubling, said at most once a minute.
#[derive(Debug)]
pub(crate) struct Waits {
    wait: Duration,
    last: Option<String>,
    older_said: Option<Instant>,
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            wait: FIRST_WAIT,
            last: None,
            older_said: None,
        }
    }
}

impl Waits {
    /// The pause after an attempt that gave `r` at `now`, and what to say.
    pub(crate) fn after(&mut self, r: &Result<Step, Failure>, now: Instant) -> (Duration, Say) {
        match r {
            Ok(Step::Held) => {
                *self = Self::default();
                (LOOK_EVERY, Say::Nothing)
            }
            Ok(Step::NotLearning) => (LEARNS_LOOK, Say::Nothing),
            Err(Failure::OlderLeader) => {
                let due = self
                    .older_said
                    .is_none_or(|t| now.saturating_duration_since(t) >= OLDER_LEADER_EVERY);
                if due {
                    self.older_said = Some(now);
                }
                (
                    OLDER_LEADER_EVERY,
                    if due { Say::OlderLeader } else { Say::Nothing },
                )
            }
            Err(Failure::Other(why)) => {
                let say = if self.last.as_deref() == Some(why.as_str()) {
                    Say::Nothing
                } else {
                    self.last = Some(why.clone());
                    Say::Failure(why.clone())
                };
                let w = self.wait;
                self.wait = (self.wait * 2).min(LONGEST_WAIT);
                (w, say)
            }
        }
    }
}

/// The certificate's side: its files, how it asks, and the slot its listeners present (set once
/// a certificate is held).
pub(crate) struct Certs {
    pub files: Files,
    pub ask: Ask,
    pub learns: Learns,
    pub slot: watch::Sender<Option<Arc<CertSlot>>>,
}

impl Certs {
    /// One attempt: the key (made once, before any request), the chain presented if there is one
    /// not due for renewal (the one kept, at the first attempt), else, once its own record
    /// learns, a new one asked of the leader, written, then presented.
    pub(crate) async fn attempt(&self) -> Result<Step, Failure> {
        let other = |e: Box<dyn std::error::Error + Send + Sync>| Failure::Other(e.to_string());
        let key = self.files.key().map_err(other)?;
        let now = OffsetDateTime::now_utc();
        let empty = self.slot.borrow().is_none();
        if let Some(pem) = empty.then(|| self.files.kept(&key, now)).flatten() {
            self.present(&pem, &key).map_err(other)?;
            tracing::info!("operators' API certificate kept on disk: served");
        }
        let held = self.slot.borrow().as_ref().map(|s| s.validity());
        if held.is_some_and(|v| !torngat_pki::renew_due(&v, now)) {
            return Ok(Step::Held);
        }
        if !(self.learns)() {
            return Ok(Step::NotLearning);
        }
        let csr = crate::promotion::csr(&key).map_err(other)?;
        let chain = (self.ask)(csr).await?;
        let v = self
            .files
            .keep(chain.as_bytes(), &key, OffsetDateTime::now_utc())
            .map_err(other)?;
        self.present(chain.as_bytes(), &key).map_err(other)?;
        tracing::info!(not_after = %v.not_after, "operators' API certificate issued by the leader: written and served");
        Ok(Step::Held)
    }

    /// Presents `chain_pem` for `key` from the next handshake on (the first: its listeners open).
    fn present(&self, chain_pem: &[u8], key: &str) -> Res<()> {
        let current = self.slot.borrow().clone();
        match current {
            Some(slot) => slot.replace(chain_pem, key.as_bytes())?,
            None => {
                let slot = Arc::new(CertSlot::from_pem(chain_pem, key.as_bytes())?);
                self.slot.send_replace(Some(slot));
            }
        }
        Ok(())
    }

    /// [`Certs::attempt`] for ever, waiting and saying as [`Waits`] decides.
    pub(crate) async fn run(self) {
        let mut waits = Waits::default();
        loop {
            let r = self.attempt().await;
            let (pause, say) = waits.after(&r, Instant::now());
            match say {
                Say::Nothing => {}
                Say::Failure(why) => tracing::warn!(error = %why,
                    "this member's operators' API certificate cannot be had or renewed now (tried again)"),
                Say::OlderLeader => tracing::warn!(
                    "the leader is of an earlier release: this member serves no operators' API until the \
                     leader is updated (one held already is served until it expires)"
                ),
            }
            tokio::time::sleep(pause).await;
        }
    }
}

/// [`serve`] once `slot` holds a certificate, or nothing when `stop` comes before.
pub(crate) async fn serve_once_held(
    at: At,
    state: AppState,
    mut slot: watch::Receiver<Option<Arc<CertSlot>>>,
    stop: Stop,
) {
    let held = tokio::select! {
        held = slot.wait_for(Option::is_some) => held.ok().and_then(|h| h.clone()),
        () = stop.clone().requested() => None,
    };
    if let Some(slot) = held {
        serve(at, state, slot, stop).await;
    }
}

/// Keeps the operators' two listeners of `at` up on `state`, presenting `slot`, each apart from the
/// other, until `stop` (the requests under way then have their time,
/// [`crate::serve::api_listener`]).
pub(crate) async fn serve(at: At, state: AppState, slot: Arc<CertSlot>, stop: Stop) {
    let loopback = at.loopback;
    let kept = |which, addr| keep_up(which, addr, at.retry, &state, &slot, &stop);
    tokio::join!(
        kept(Listener::Loopback, Arc::new(move || Some(loopback))),
        kept(Listener::Network, at.network.clone()),
    );
}

/// Keeps one of the operators' listeners up, where `addr` says at each try: one that cannot open,
/// or that ends, is tried again after `retry`, and what is wrong is logged when it changes.
async fn keep_up(
    which: Listener,
    addr: Where,
    retry: Duration,
    state: &AppState,
    slot: &Arc<CertSlot>,
    stop: &Stop,
) {
    let mut said = None;
    loop {
        let open = |addr| {
            let (slot, state) = (slot.clone(), state.clone());
            let serves = crate::serve::Serves::AdministratorKeys(Side::Platform, which);
            crate::serve::api_listener(addr, serves, slot, state, stop.clone())
        };
        let wrong = match addr().map(|a| (a, open(a))) {
            None => "this member's record gives no address to listen on yet".to_owned(),
            Some((_, Err(e))) => e.to_string(),
            Some((addr, Ok(serving))) => {
                tracing::info!(%addr, ?which, "operators' API up (/v1/platform/...)");
                said = None;
                match serving.await {
                    Ok(()) => return,
                    Err(e) => e,
                }
            }
        };
        if said.as_ref() != Some(&wrong) {
            tracing::error!(?which, error = %wrong, ?retry,
                "the operators' API does not listen here: tried again (said once)");
            said = Some(wrong);
        }
        tokio::select! {
            () = tokio::time::sleep(retry) => {}
            () = stop.clone().requested() => return,
        }
    }
}

#[cfg(test)]
mod tests;
