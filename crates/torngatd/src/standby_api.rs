//! The API on a member that does not run the controller's services (#144 8c): a standby, or a
//! controller member before it holds the keys a leader needs. It serves the API's router on the
//! same two listeners as a voter (loopback and network), with a certificate for `api.torngat` that
//! the leader issued it on its own peer connection (`Cluster.IssueApiCertificate`,
//! [`torngat_peer::api_cert`]), for a key it made and keeps. It answers only its version and sends
//! the administrator to the leader (or answers that none is known), whatever its replica takes
//! itself for ([`torngat_apiserver::Runs::NoServices`]); it never reports that it runs the
//! services, and runs no control and no join endpoint.
//!
//! - The key: `member/api.key` (PKCS#8 PEM, 0600), made once (P-256, as the controller
//!   certificate's, [`crate::promotion::key`]) and written before its request leaves the node.
//!   The chain: `member/api.pem`. Both go with the member directory when the membership ends.
//! - A chain is kept and presented only if its leaf has the API profile (`api.torngat` alone,
//!   server authentication only), is for that key, is the cluster CA's and is valid now. A kept
//!   chain is served at start without asking anyone.
//! - Asked when there is none valid, and again once two thirds of its life have passed, looked at
//!   at start and each hour, only once its own record learns (`learner` or `ready`, as this
//!   replica's roster has it, Q69 b: the leader issues one only then; looked at every 5 s until
//!   then, so no request leaves while the record is `adding`).
//!   A renewed chain is written before it is presented. A failure waits one minute, doubling up
//!   to 16, each new reason logged once.
//! - A leader of an earlier release refuses the call as unknown: no certificate (or the one held,
//!   kept while valid), asked again every minute, and said at `warn` once a minute.
//! - The listeners open only once a certificate is held. One that cannot be opened, or that ends,
//!   is logged and tried again every 30 s: the store and the peer listener run on whatever the
//!   API does (a standby's first duty is its copy).

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::Instant;
use torngat_api::Name;
use torngat_apiserver::Listener;
use torngat_controller::CertSlot;
use zeroize::Zeroizing;

use crate::Res;
use crate::promotion::{FIRST_WAIT, LONGEST_WAIT};

/// The API certificate's key (PEM, 0600) and chain (PEM), in the member directory.
pub(crate) const KEY: &str = "api.key";
pub(crate) const CHAIN: &str = "api.pem";
/// How often the certificate held is looked at for renewal.
const LOOK_EVERY: Duration = Duration::from_secs(3600);
/// How often a member whose own record does not learn yet (just joined) looks again: a read of its
/// replica's state, nothing asked of anyone.
const LEARNS_LOOK: Duration = Duration::from_secs(5);
/// How often a member whose leader does not know the call asks again, and says so.
const OLDER_LEADER_EVERY: Duration = Duration::from_secs(60);
/// How long the leader may take to answer.
const ASK_WAIT: Duration = Duration::from_secs(10);
/// The wait before a listener that could not open, or that ended, is tried again.
pub(crate) const LISTEN_RETRY: Duration = Duration::from_secs(30);

/// Where a member's API listens: the controller program's addresses (`torngatd controller`'s
/// flags, the same as a voter's), and how long it waits before it tries a listener again.
#[derive(Debug, Clone, Copy)]
pub(crate) struct At {
    pub loopback: SocketAddr,
    pub network: SocketAddr,
    pub retry: Duration,
}

/// The leader's answer to a request for a certificate, by the member this replica takes for the
/// leader ([`ask_leader`] on the member's peer connection, or a test's).
pub(crate) type Ask = Arc<
    dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = Result<String, Failure>> + Send>> + Send + Sync,
>;

/// [`torngat_peer::api_cert::ask`] on `wired`'s peer connections: a leader that does not know the
/// call is [`Failure::OlderLeader`].
async fn ask_leader(wired: &torngat_peer::Wired, csr: Vec<u8>) -> Result<String, Failure> {
    torngat_peer::api_cert::ask(&wired.dialer, &wired.store, csr, ASK_WAIT)
        .await
        .map_err(|e| {
            if e.unknown_call() {
                Failure::OlderLeader
            } else {
                Failure::Other(e.to_string())
            }
        })
}

/// Whether this member's own record learns (`learner` or `ready`), as its replica's roster has it.
pub(crate) type Learns = Arc<dyn Fn() -> bool + Send + Sync>;

/// Whether member `id`'s record learns (`learner` or `ready`, not removed) in `roster`: this
/// replica's records, read from its own copy by the roster's task (no read of the store here).
pub(crate) fn own_record_learns(
    roster: &dyn torngat_peer::Roster,
    id: torngat_store::NodeId,
) -> bool {
    roster
        .members()
        .is_some_and(|m| m.iter().any(|m| m.id == id && m.learns && !m.removed))
}

/// The certificate's files and what checks a chain: the member directory and the cluster CA's
/// certificate (DER).
pub(crate) struct Files {
    pub dir: PathBuf,
    pub ca_der: Vec<u8>,
}

impl Files {
    pub(crate) fn of(data: &Path, ca_der: &[u8]) -> Self {
        Self {
            dir: data.join(crate::member::MEMBER_DIR),
            ca_der: ca_der.to_vec(),
        }
    }

    /// The key (PEM): read, or made and written (0600) once. Its directory made if it is not
    /// there.
    pub(crate) fn key(&self) -> Res<Zeroizing<String>> {
        crate::private_dir(&self.dir)?;
        crate::promotion::key(&self.dir.join(KEY))
    }

    /// Whether `chain_pem` may be kept and presented for `key`: its leaf has the API profile, is
    /// for that key, is the cluster CA's and is valid at `now`. Its validity.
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
        if !torngat_pki::member::is_api_certificate(&leaf) {
            return Err("not an API certificate (api.torngat, server authentication)".into());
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
            tracing::info!("API certificate kept on disk: served");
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
        tracing::info!(not_after = %v.not_after, "API certificate issued by the leader: written and served");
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
                    "this member's API certificate cannot be had or renewed now (tried again)"),
                Say::OlderLeader => tracing::warn!(
                    "the leader is of an earlier release: this member serves no API until the \
                     leader is updated (one held already is served until it expires)"
                ),
            }
            tokio::time::sleep(pause).await;
        }
    }
}

/// Serves `state` on the two listeners of `at` once `slot` holds a certificate, for ever: a
/// listener that cannot open, or that ends, is logged and both are tried again after `at.retry`.
pub(crate) async fn serve(
    at: At,
    state: torngat_apiserver::AppState,
    mut slot: watch::Receiver<Option<Arc<CertSlot>>>,
) {
    let held = match slot.wait_for(Option::is_some).await {
        Ok(held) => held.clone(),
        Err(_) => return,
    };
    let Some(slot) = held else {
        return;
    };
    loop {
        let opened =
            crate::api_listener(at.loopback, slot.clone(), state.clone(), Listener::Loopback)
                .and_then(|local| {
                    let network = crate::api_listener(
                        at.network,
                        slot.clone(),
                        state.clone(),
                        Listener::Network,
                    )?;
                    Ok((local, network))
                });
        match opened {
            Ok((local, network)) => {
                tracing::info!(api = %at.loopback, api_tls = %at.network,
                    "API up (a member that does not run the controller's services: it answers its \
                     version and sends the administrator to the leader)");
                let ended = tokio::select! {
                    r = local => r,
                    r = network => r,
                };
                let why = ended.err().unwrap_or_default();
                tracing::error!(error = %why, retry = ?at.retry, "the API's listeners stopped: tried again");
            }
            Err(e) => tracing::error!(error = %e, retry = ?at.retry,
                "cannot open the API's listeners: tried again (the store runs on)"),
        }
        tokio::time::sleep(at.retry).await;
    }
}

/// The API of a member without the controller's services, running until [`StandbyApi::stop`].
pub(crate) struct StandbyApi {
    task: tokio::task::JoinHandle<()>,
}

impl StandbyApi {
    /// Starts it for the member whose store and peer connections are `wired`, on node `node`
    /// whose controller program keeps its files in `data`, of the cluster CA `ca_der`.
    pub(crate) fn start(
        data: &Path,
        node: Name,
        ca_der: &[u8],
        at: At,
        wired: Arc<torngat_peer::Wired>,
    ) -> Res<Self> {
        let seam = crate::serving_seam(&wired, &node);
        let state = torngat_apiserver::AppState {
            seam: seam.clone(),
            admin_keys: torngat_apiserver::admin_keys::KeyCache::new()?,
            ca_hash: torngat_pki::CaHash::of(ca_der),
            cluster: wired.cluster(),
            backup: torngat_apiserver::Backup::new(|| async {
                Err(torngat_apiserver::ApiError::Unavailable)
            }),
            uploads: None,
            consoles: torngat_apiserver::Consoles::new(
                |_, _, _| async { Err(torngat_apiserver::ConsoleError::Unreachable) },
                |_, _, _| async { Err(torngat_apiserver::ConsoleError::Unreachable) },
            ),
            leader: crate::roster_leader(&wired),
            current: torngat_members::leader::Current::new(seam.clone()),
            runs: torngat_apiserver::Runs::NoServices,
            // No scheduler runs on a standby: `status.scheduler` is never shown here.
            scheduler: torngat_seam::SchedulerStatusHandle::default(),
        };
        // A read index of the leader each second, for the follower half of `Current` (#144 8d,
        // Q91 a): stopped with the API.
        let follow = crate::follow_leader(&wired, state.current.clone());
        let (tx, rx) = watch::channel(None);
        let asking = wired.clone();
        let certs = Certs {
            files: Files::of(data, ca_der),
            ask: Arc::new(move |csr| {
                let w = asking.clone();
                Box::pin(async move { ask_leader(&w, csr).await })
            }),
            learns: {
                use torngat_store::Leadership as _;
                let (roster, id) = (wired.roster.clone(), seam.id());
                Arc::new(move || own_record_learns(&*roster, id))
            },
            slot: tx,
        };
        let task = tokio::spawn(async move {
            tokio::join!(certs.run(), serve(at, state, rx), follow);
        });
        Ok(Self { task })
    }

    /// Stops it: its listeners close (no connection is taken from then on) and its certificate
    /// is no longer looked at. A connection already open runs in a task of its own and ends on
    /// its own (the client's close or the read timeout); after the store stops, it can only be
    /// answered that nothing is known. Harmless: this stop comes only when the member's program
    /// stops or its membership ends, and the process exits or the connection ends with it.
    pub(crate) async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

#[cfg(test)]
mod tests;
