//! Registering the node, keeping its status current, and opening the `Sync` stream, on the
//! leader or a voter.

use crate::certs::held_expiry;
use crate::kept::{Aborting, Kept};
use crate::{
    AgentConfig, AgentError, Connector, HEARTBEAT_EVERY, HOST_EVERY, INVENTORY_EVERY, Synced,
    backoff, budget, controllers, disks, inventory, sync,
};
use tonic::transport::Channel;
use torngat_proto::API_VERSION;
use torngat_proto::protocol::Speaks;
use torngat_proto::v1::RegisterRequest;
use torngat_proto::v1::control_client::ControlClient;

/// A `Register` of the node's status (`json`), with the control protocol numbers it speaks.
fn register_request(json: Vec<u8>, speaks: Speaks) -> RegisterRequest {
    RegisterRequest {
        api_version: API_VERSION.into(),
        node_status_json: json,
        protocol: speaks.own,
        protocol_oldest: speaks.oldest,
    }
}

/// The control protocol numbers the node of `cfg` speaks: this release's, unless a test says
/// others ([`controllers::Follow::speaks`]).
pub(crate) fn speaks_of(cfg: &AgentConfig) -> Speaks {
    cfg.follow
        .as_ref()
        .map_or(Speaks::THIS_RELEASE, |f| f.speaks)
}

/// What holds the status loop's `Register` back after one that failed.
struct Hold {
    until: Option<tokio::time::Instant>,
    policy: backoff::Policy,
    waits: backoff::Backoff,
}

impl Hold {
    /// Nothing held back; the waits of `policy`.
    fn new(policy: backoff::Policy) -> Self {
        Self {
            until: None,
            policy,
            waits: backoff::Backoff::new(policy),
        }
    }

    /// Whether a wait is still running.
    fn on(&self) -> bool {
        self.until
            .is_some_and(|until| tokio::time::Instant::now() < until)
    }

    /// The controller took one: the waits begin again.
    fn taken(&mut self) {
        self.waits = backoff::Backoff::new(self.policy);
    }

    /// Holds back what follows after the failure `e`: for the wait that a refusal for the write budget
    /// asks ([`budget`]), else, where the failure passes by itself, for the next of the waits between
    /// connections, so that a store that does not answer is not asked by every node at once.
    /// `Unknown` passes too: tonic gives it for one call cut short on a connection that lives on (an h2
    /// error without a listed reason, an answer without `grpc-status`). Returns whether it holds: any
    /// other failure would come again as soon, and what it refuses waits for the next look.
    fn failed(&mut self, e: &tonic::Status) -> bool {
        use tonic::Code::{Aborted, Cancelled, DeadlineExceeded, Internal, Unavailable, Unknown};
        let seed = backoff::spread_seed();
        let refused = budget::wait_after(e, seed);
        let wait = match (refused, e.code()) {
            (Some(wait), _) => wait,
            (None, Aborted | Cancelled | DeadlineExceeded | Internal | Unavailable | Unknown) => {
                self.waits.next(None, seed)
            }
            (None, _) => {
                tracing::warn!(error = %e, "cannot send the inventory");
                return false;
            }
        };
        let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        if refused.is_some() {
            tracing::info!(
                wait_ms,
                "the controller refused the node's status: it waits"
            );
        } else {
            tracing::warn!(error = %e, wait_ms, "cannot send the inventory: sent again after the wait");
        }
        self.until = Some(tokio::time::Instant::now() + wait);
        true
    }
}

/// Sends `now` when it differs from what the controller has (`last`), which it then becomes,
/// unless a failure holds it back (`held`). Whether `now` is held back, by a wait running or by this
/// failure: the caller sends it again once the wait is over.
async fn report(
    client: &mut ControlClient<Channel>,
    last: &mut torngat_api::node::NodeStatus,
    now: torngat_api::node::NodeStatus,
    kept: &Kept,
    speaks: Speaks,
    held: &mut Hold,
) -> bool {
    if now == *last {
        return false;
    }
    if held.on() {
        return true;
    }
    match serde_json::to_vec(&now) {
        Err(e) => tracing::error!(error = %e, "cannot encode the inventory"),
        Ok(json) => {
            let r = client.register(register_request(json, speaks)).await;
            match r {
                Ok(_) => {
                    held.taken();
                    kept.reported(&now);
                    *last = now;
                }
                Err(e) => return held.failed(&e),
            }
        }
    }
    false
}

/// `Register` of `json` at a session's start: refused for the write budget, sent again on the same
/// connection once its wait is over, at most [`budget::REGISTER_RESENDS`] times; any other
/// failure, or one refusal more, is the session's end, as before.
pub(crate) async fn register_at_start(
    client: &mut ControlClient<Channel>,
    json: &[u8],
    speaks: Speaks,
) -> Result<torngat_proto::v1::RegisterResponse, tonic::Status> {
    let mut resent = 0;
    loop {
        let refused = match client
            .register(register_request(json.to_vec(), speaks))
            .await
        {
            Ok(answer) => return Ok(answer.into_inner()),
            Err(s) => s,
        };
        let wait = budget::wait_after(&refused, backoff::spread_seed());
        let Some(wait) = wait.filter(|_| resent < budget::REGISTER_RESENDS) else {
            return Err(refused);
        };
        resent += 1;
        tracing::info!(
            wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            resent,
            "the controller refused the registration: sent again after the wait"
        );
        tokio::time::sleep(wait).await;
    }
}

/// Keeps the controller's copy of the node's status current, from what the session registered
/// (`last`): the host status at once and every [`HOST_EVERY`], and as soon as the membership, the
/// member fault or the compute report changes; the inventory at once (the session registers
/// without asking the disks, which can take a while), then every [`INVENTORY_EVERY`]. Only a
/// status that changed is sent; where that fails and may pass, again after a wait ([`Hold`]).
pub(crate) async fn refresh_inventory(
    mut client: ControlClient<Channel>,
    mut last: torngat_api::node::NodeStatus,
    kept: Kept,
    cfg: AgentConfig,
) {
    // The first full look at once; the next at a random point of the period, so that nodes that
    // connected together do not look (and call) together. The host status is looked at every
    // [`HOST_EVERY`] from the start, whatever that point.
    let mut full_look = tokio::time::Instant::now();
    let mut next_look = backoff::phase(INVENTORY_EVERY, backoff::spread_seed());
    let speaks = speaks_of(&cfg);
    let mut held = Hold::new(cfg.reconnect);
    loop {
        // A wait that is over holds nothing back, and wakes no later pass.
        held.until = held.until.filter(|_| held.on());
        // First, and alone: it is quick, and a full look waits for the disks. The controller key
        // ids too: they change once, when the daemon has taken the keys.
        let host = kept.host().await;
        let keys = inventory::controller_keys();
        let runs = inventory::runs_controller();
        let refusal = inventory::controller_refusal().map(str::to_owned);
        let fault = inventory::member_fault();
        let membership = inventory::membership();
        let compute = kept.compute_report();
        if host != last.host
            || keys != last.controller_keys
            || runs != last.runs_controller
            || refusal != last.controller_refusal
            || fault != last.member_fault
            || membership != last.membership
            || compute != last.compute
        {
            let now = torngat_api::node::NodeStatus {
                host: host.clone(),
                controller_keys: keys,
                runs_controller: runs,
                controller_refusal: refusal,
                member_fault: fault,
                membership,
                compute: compute.clone(),
                ..last.clone()
            };
            report(&mut client, &mut last, now, &kept, speaks, &mut held).await;
        }
        // A full look waits for the hold to be over, not for the next period.
        if tokio::time::Instant::now() >= full_look && !held.on() {
            full_look = tokio::time::Instant::now() + next_look;
            next_look = INVENTORY_EVERY;
            let mut now = inventory::collect(env!("CARGO_PKG_VERSION"));
            now.inventory.devices =
                disks::collect(&kept.0.disk_root, &last.inventory.devices).await;
            // A renewed certificate is reported within one look.
            now.held_certificate_expire_time = held_expiry(&cfg);
            now.host = host;
            now.compute = compute;
            // Not taken: looked at again once the wait is over, not a period later.
            if report(&mut client, &mut last, now, &kept, speaks, &mut held).await
                && let Some(until) = held.until
            {
                full_look = until;
            }
        }
        kept.0
            .looks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // The membership, the member fault and whether it runs the controller's services are sent
        // at once when they change (`inventory::set_membership`, `inventory::set_member_fault`,
        // `inventory::set_runs_controller`), and so is the compute report
        // (`Kept::compute_report`).
        // The end of a hold sends what was held back; one that ended since the top of this pass
        // ends at once.
        let hold_over = async {
            match held.until {
                Some(until) => tokio::time::sleep_until(until).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = tokio::time::sleep(HOST_EVERY) => {}
            () = inventory::changed() => {}
            () = kept.0.sweeps.changed() => {}
            () = hold_over => {}
        }
    }
}

/// Opens the `Sync` stream on `client`, its inventory first.
async fn open_stream(
    client: &mut ControlClient<Channel>,
    synced: &mut Synced,
) -> Result<tonic::Streaming<torngat_proto::v1::SyncDown>, AgentError> {
    let pages = synced.open();
    Ok(client.sync(tokio_stream::iter(pages)).await?.into_inner())
}

/// The node's stream on the voter at `to`; on the session's connection (`client`, the leader)
/// when there is none or it gives no stream, that voter then held back. `elsewhere`, whether the
/// leader's heartbeats leave the stream out, follows.
pub(crate) async fn take_stream(
    connector: &Connector,
    kept: &Kept,
    client: &mut ControlClient<Channel>,
    synced: &mut Synced,
    to: Option<std::net::SocketAddr>,
    elsewhere: &std::sync::atomic::AtomicBool,
) -> Result<(tonic::Streaming<torngat_proto::v1::SyncDown>, Option<Voter>), AgentError> {
    if let Some(addr) = to {
        // Bounded, as a stream that does not open: the session's `Requests` waits for it.
        let opened = tokio::time::timeout(
            controllers::VOTER_OPEN,
            Voter::open(connector, addr, synced),
        )
        .await;
        let why = match opened {
            Ok(Ok((stream, voter))) => {
                elsewhere.store(true, std::sync::atomic::Ordering::SeqCst);
                return Ok((stream, Some(voter)));
            }
            Ok(Err(e)) => no_stream_why(&e),
            Err(_) => "no answer in time",
        };
        kept.after_voter(addr, false, why);
    }
    elsewhere.store(false, std::sync::atomic::Ordering::SeqCst);
    Ok((open_stream(client, synced).await?, None))
}

/// The voter that serves the node's stream in a session with the leader (#144 7d): its address,
/// and the task that sends it that stream's heartbeats. Both end with the session (and the
/// connection with the stream): no stream is taken from a voter without a session with the
/// leader.
pub(crate) struct Voter {
    pub(crate) addr: std::net::SocketAddr,
    /// When its comparison must be complete ([`controllers::VOTER_COMPARE`] from the stream's
    /// opening); `None` once it is.
    pub(crate) compare_by: Option<tokio::time::Instant>,
    _heartbeat: Aborting,
}

impl Voter {
    /// When the voter of the session, if any, must have completed its comparison.
    pub(crate) fn compare_by(voter: &Option<Voter>) -> Option<tokio::time::Instant> {
        voter.as_ref().and_then(|v| v.compare_by)
    }

    /// Dials the voter at `addr` with the session's checks of a controller (`connector`) and
    /// opens the node's stream there, with its heartbeats. A refused or failed heartbeat there
    /// is logged and changes nothing: it gives no hint, and only the stream's end counts.
    async fn open(
        connector: &Connector,
        addr: std::net::SocketAddr,
        synced: &mut Synced,
    ) -> Result<(tonic::Streaming<torngat_proto::v1::SyncDown>, Voter), AgentError> {
        let mut client = connector.at(&addr.to_string()).connect().await?;
        let stream = open_stream(&mut client, synced).await?;
        let beat = synced.heartbeats();
        let phase = backoff::phase(HEARTBEAT_EVERY, backoff::spread_seed());
        let heartbeat = Aborting(tokio::spawn(async move {
            tokio::time::sleep(phase).await;
            let mut said = None;
            loop {
                if let Err(e) = client.heartbeat(beat()).await
                    && let Some(why) = beat_failed(&mut said, std::time::Instant::now(), e)
                {
                    tracing::warn!(controller = %addr, why,
                        "heartbeat to the voter that serves this node's stream failed");
                }
                tokio::time::sleep(HEARTBEAT_EVERY).await;
            }
        }));
        tracing::info!(controller = %addr, "this node's stream is taken from a voter");
        Ok((
            stream,
            Voter {
                addr,
                compare_by: Some(tokio::time::Instant::now() + controllers::VOTER_COMPARE),
                _heartbeat: heartbeat,
            },
        ))
    }
}

/// What the node says of a heartbeat to its voter that failed with `e`: its fixed word
/// ([`no_stream_why`], never the controller's text), at most once per
/// [`controllers::SAY_EVERY`] (`said`: when it last said one); `None`: nothing now.
fn beat_failed(
    said: &mut Option<std::time::Instant>,
    now: std::time::Instant,
    e: tonic::Status,
) -> Option<&'static str> {
    controllers::spaced(said, now, controllers::SAY_EVERY)
        .then(|| no_stream_why(&AgentError::Rpc(e)))
}

/// The next message of the session's stream (`None` only while the next one opens).
pub(crate) async fn next_down(
    stream: &mut Option<tonic::Streaming<torngat_proto::v1::SyncDown>>,
) -> Result<Option<torngat_proto::v1::SyncDown>, tonic::Status> {
    match stream {
        Some(s) => s.message().await,
        None => std::future::pending().await,
    }
}

/// Why a voter gave no stream, as the node says it: a fixed word for each reason (the marker of
/// a controller that is not current or does not lead, the control protocol's refusal, the status
/// code, the kind of message refused). Never a text the controller sent.
pub(crate) fn no_stream_why(e: &AgentError) -> &'static str {
    use torngat_proto::leader::{NOT_CURRENT, NOT_LEADER};
    match e {
        AgentError::Rpc(s) if s.metadata().get(NOT_CURRENT).is_some() => "not current",
        AgentError::Rpc(s) if s.metadata().get(NOT_LEADER).is_some() => "not the leader",
        // Whether it is a refusal for the protocol only: the node's numbers named in it do not
        // matter here.
        AgentError::Rpc(_) | AgentError::Sync(sync::SyncError::ControlProtocol(_))
            if e.control_protocol(Speaks::THIS_RELEASE).is_some() =>
        {
            "control protocol refused"
        }
        AgentError::Rpc(s) => s.code().description(),
        AgentError::Sync(sync::SyncError::CompareAgain { .. }) => "a message out of order",
        AgentError::Sync(sync::SyncError::BelowFence { .. }) => "a comparison below the fence",
        AgentError::Sync(_) => "a message refused",
        AgentError::Transport(_) => "cannot be reached",
        _ => "failed",
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// #144 7d-2 (SECURITY-NOTES, the node's side): a heartbeat to the voter that fails is said
    /// at most once a minute, in a fixed word; the controller's text never reaches the log.
    #[test]
    fn a_failed_heartbeat_to_the_voter_is_said_once_a_minute_in_a_fixed_word() {
        let t0 = std::time::Instant::now();
        let secret = "text from the controller 0xdeadbeef";
        let mut said = None;
        let mut marked = tonic::Status::unavailable(secret);
        marked
            .metadata_mut()
            .insert(torngat_proto::leader::NOT_CURRENT, "1".parse().unwrap());
        assert_eq!(beat_failed(&mut said, t0, marked), Some("not current"));
        let plain = tonic::Status::permission_denied(secret);
        let within = t0 + controllers::SAY_EVERY - std::time::Duration::from_millis(1);
        assert_eq!(
            beat_failed(&mut said, within, plain.clone()),
            None,
            "within a minute"
        );
        let word = beat_failed(&mut said, t0 + controllers::SAY_EVERY, plain).unwrap();
        assert_eq!(word, tonic::Code::PermissionDenied.description());
        assert!(!word.contains(secret));
    }

    /// A failure that passes holds the next `Register` back, for longer each time; one that is taken makes
    /// the waits begin again. A failure that would come again holds nothing back.
    #[tokio::test(start_paused = true)]
    async fn the_waits_of_a_failed_register_begin_again_once_one_is_taken() {
        let policy = backoff::Policy::AGENT;
        let mut held = Hold::new(policy);
        let passes = tonic::Status::unavailable("store unavailable, retry");
        for _ in 0..8 {
            assert!(held.failed(&passes));
        }
        assert_eq!(held.waits.drawn_under(), policy.max);
        held.taken();
        assert!(held.failed(&passes));
        assert_eq!(held.waits.drawn_under(), policy.first);
        assert!(held.until.unwrap() <= tokio::time::Instant::now() + policy.first);

        let mut held = Hold::new(policy);
        assert!(!held.failed(&tonic::Status::invalid_argument("malformed")));
        assert!(held.until.is_none());
        // One call cut short, as tonic says it.
        assert!(held.failed(&tonic::Status::unknown("h2 protocol error")));
        assert!(held.until.is_some());
    }
}
