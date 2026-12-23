//! One fake node: what a real agent does over its connection (`torngat_agent::session`), with
//! nothing behind it. It connects with its own key and certificate (TLS sessions resumed across
//! reconnects, as the agent does), registers, sends a heartbeat every
//! [`torngat_agent::HEARTBEAT_EVERY`] from a random phase (with its stream's numbering and
//! digest), opens the `Sync` and request streams (listing what it holds,
//! [`torngat_agent::Synced`], kept across its sessions as the agent keeps it), reports each
//! instance it is wanted to hold as running (or stopped; also one its freezes cover, #552) once
//! per generation and session, and honours the controller's refusal of a report for its write
//! budget as the agent does ([`torngat_agent::budget`], counted as `report_instance.refused`).
//!
//! As the agent since #503, it reads its stream beside its reports: a reader takes every message
//! as it comes and publishes the newest set, a worker reports on it, so a report the controller is
//! slow to answer never stops the node reading (messages read meanwhile are counted as
//! `sync.messages_while_reporting`).
//!
//! As the agent, it follows the leader: its rounds of candidates (the controller of its last
//! complete comparison, the controller list that comparison sent, `--control`), a refusal's hint
//! followed at once, decided by the agent's own [`Round`]. Before every round it waits as the
//! agent does: the agent's own [`Backoff`] under its policy, reset by a session that got its set
//! and lasted, or at once after a moved leader or a request for a new comparison ([`QuickWait`]).
//! What it holds is checked after each comparison and each later change ([`crate::check`]), and
//! every call timed (a failed one as `<call>.failed`).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tokio::sync::watch;
use tonic::transport::Channel;
use torngat_agent::Synced;
use torngat_agent::backoff::{Backoff, Policy, phase as phase_of, spread_seed};
use torngat_agent::budget::HeldBack;
use torngat_agent::controllers::{
    AfterSession, BeatHint, QuickWait, Round, asked, refusal, take_list,
};
use torngat_api::compute::{Instance, PowerState};
use torngat_api::node::NodeHolds;
use torngat_proto::API_VERSION;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{
    Failed, InstanceReport, NodeAnswer, RegisterRequest, ReportResponse, node_answer,
};

use crate::check::NodeView;
use crate::stats::Stats;

/// How the node chosen to flap changes its reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FlapKind {
    /// `ReportInstance` with a new message each time (one instance write each).
    Report,
    /// `Register` with a new agent version each time (one node write each).
    Register,
}

/// What the node is wanted to hold, for its worker.
#[derive(Default)]
struct Set {
    instances: Vec<Instance>,
    /// The operator's freezes; `None`: not told, or not readable, and nothing starts.
    holds: Option<NodeHolds>,
}

#[derive(Debug, Clone, Copy)]
pub struct Flap {
    pub kind: FlapKind,
    /// Calls in flight at once (a connection carries at most 32 streams).
    pub concurrency: usize,
}

/// What every fake node shares.
#[derive(Debug, Clone)]
pub struct Shared {
    pub stats: Arc<Stats>,
    /// Bumped to make every node end its session at once.
    pub reconnect: watch::Receiver<u64>,
    /// Changes through the API before this are not timed.
    pub since: OffsetDateTime,
}

pub struct FakeNode {
    pub name: String,
    pub connector: torngat_agent::Connector,
    /// How long it waits before each connection attempt.
    pub policy: Policy,
    /// What it registers with.
    pub status: serde_json::Value,
    pub view: Arc<Mutex<NodeView>>,
    pub shared: Shared,
    pub flap: Option<Flap>,
    /// Loopback addresses are taken in a controller list and a refusal's hint: only for tests
    /// that run every controller on one machine, as the agent's `Follow::loopback`.
    pub loopback: bool,
}

impl std::fmt::Debug for FakeNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeNode")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The wait before the next connection attempt: the agent's own, from `waits`, given how long
/// the last session lasted after its first set.
fn next_wait(waits: &mut Backoff, held: Option<Duration>, random: u64) -> Duration {
    waits.next(held, random)
}

/// Why a session ended: counted as `session.end.<this>`.
#[derive(Debug)]
enum End {
    Connect,
    Rpc(&'static str, tonic::Status),
    Closed(&'static str),
    Undecodable,
    Forced,
}

impl End {
    fn label(&self) -> String {
        match self {
            End::Connect => "connect".into(),
            End::Rpc(what, s) => format!("{what}.{:?}", s.code()),
            End::Closed(what) => format!("{what}.closed"),
            End::Undecodable => "undecodable_or_refused".into(),
            End::Forced => "forced".into(),
        }
    }

    /// The controller's answer that ended it, if one did.
    fn status(&self) -> Option<&tonic::Status> {
        match self {
            End::Rpc(_, s) => Some(s),
            _ => None,
        }
    }

    /// Whether the controller asked for a new comparison, as the agent takes it from the
    /// leader's stream: ended with "compare again", or with no status.
    fn compare_again(&self) -> bool {
        match self {
            End::Rpc("sync", s) => torngat_agent::synced::is_compare_again(s),
            End::Closed("sync") => true,
            _ => false,
        }
    }
}

/// Aborts a task when dropped.
struct Aborting(tokio::task::JoinHandle<()>);

impl Drop for Aborting {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Calls of this process in flight (a call dropped with its session leaves too).
static IN_FLIGHT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct InFlight;

impl InFlight {
    fn enter(stats: &Stats) -> Self {
        let n = IN_FLIGHT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        stats.in_flight("rpc", n);
        InFlight
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Times `f` as `what`, or counts its error as `what.err.<code>` (timed as `what.failed`).
async fn timed<T>(
    stats: &Stats,
    what: &'static str,
    f: impl std::future::Future<Output = Result<T, tonic::Status>>,
) -> Result<T, End> {
    timed_status(stats, what, f)
        .await
        .map_err(|s| End::Rpc(what, s))
}

/// [`timed`], with the error as it came.
async fn timed_status<T>(
    stats: &Stats,
    what: &'static str,
    f: impl std::future::Future<Output = Result<T, tonic::Status>>,
) -> Result<T, tonic::Status> {
    let started = Instant::now();
    let r = {
        let _counted = InFlight::enter(stats);
        f.await
    };
    match r {
        Ok(v) => {
            stats.time(what, started.elapsed());
            Ok(v)
        }
        Err(s) => {
            // An error that does not come from the controller's own answers says why here.
            if matches!(s.code(), tonic::Code::Internal | tonic::Code::Unknown) {
                tracing::warn!(what, code = ?s.code(), message = s.message(), "call failed");
            }
            stats.count(&format!("{what}.err.{:?}", s.code()));
            // A call that fails after seconds (a refusal at a leader change) is seen too.
            stats.time(&format!("{what}.failed"), started.elapsed());
            Err(s)
        }
    }
}

/// What a fake node keeps across its sessions, as the agent keeps it.
#[derive(Default)]
struct Kept {
    /// What it holds from the controller.
    synced: Synced,
    /// The controllers the last complete comparison listed (none before, or from a controller
    /// that sends none): the candidates of its rounds.
    list: Vec<SocketAddr>,
    /// The controller of its last complete comparison: tried first in a round.
    last: Option<String>,
    /// Since when it has had no session with a set.
    down_since: Option<Instant>,
}

/// How one session ended.
struct Session {
    end: End,
    /// When its first set arrived; `None` if none did.
    first_set: Option<Instant>,
    /// The leader a refusal of this controller named: its end, or its last heartbeat refused.
    moved: Option<SocketAddr>,
}

impl FakeNode {
    /// Runs rounds forever, as the agent does ([`torngat_agent::controllers::Round`]): each tries
    /// the controller of its last complete comparison, then the list that comparison sent (from
    /// a place taken from its name), then `--control`, each at once until one gives a set. A
    /// refusal that names the leader is followed at once, a hinted leader that cannot serve yet is
    /// dialed again after its short wait ([`torngat_agent::controllers::Round::after_session`]);
    /// a session ended by a moved leader or a request for a new comparison starts the next round
    /// at once, at most once per spacing ([`QuickWait`]); otherwise the next round waits as the
    /// agent's backoff says.
    pub async fn run(mut self) {
        let stats = self.shared.stats.clone();
        let mut waits = Backoff::new(self.policy);
        let mut kept = Kept::default();
        let mut quick = QuickWait::default();
        // How long the last session lasted after its first set.
        let mut held = None;
        let mut moved: Option<SocketAddr> = None;
        let mut compare_again = false;
        loop {
            let wait = if quick.at_once(asked(moved.is_some(), compare_again), Instant::now()) {
                Duration::ZERO
            } else {
                next_wait(&mut waits, held, spread_seed())
            };
            tokio::time::sleep(wait).await;
            let mut round = Round::new(
                &self.name,
                None,
                kept.last.as_deref(),
                &kept.list,
                Some(self.connector.addr()),
            );
            if let Some(leader) = moved.take()
                && round.follow(leader)
            {
                stats.count("leader.followed");
            }
            let mut served = false;
            while let Some(addr) = round.next() {
                self.shared.reconnect.borrow_and_update();
                let reconnect = self.shared.reconnect.clone();
                let s = self
                    .session(&self.connector.at(&addr), reconnect, &mut kept)
                    .await;
                stats.count(&format!("session.end.{}", s.end.label()));
                kept.down_since.get_or_insert_with(Instant::now);
                // Ended by `SIGUSR1` before its set: the round ends, and the next waits as usual.
                if s.first_set.is_none() && matches!(s.end, End::Forced) {
                    break;
                }
                if let Some(t) = s.first_set {
                    served = true;
                    held = Some(t.elapsed());
                    kept.last = Some(addr);
                    compare_again = s.end.compare_again();
                    moved = s.moved;
                    break;
                }
                let next = round.after_session(
                    &addr,
                    s.end.status(),
                    self.loopback,
                    Instant::now(),
                    spread_seed(),
                );
                match next {
                    AfterSession::Again(wait) => {
                        stats.count("round.again");
                        tokio::time::sleep(wait).await;
                    }
                    AfterSession::Refused { followed, .. } => stats.count(if followed {
                        "round.refused.followed"
                    } else {
                        "round.refused"
                    }),
                    AfterSession::Next => {}
                }
            }
            if !served {
                held = None;
                compare_again = false;
                stats.count("round.unserved");
            }
        }
    }

    /// One session with the controller of `connector`.
    async fn session(
        &self,
        connector: &torngat_agent::Connector,
        reconnect: watch::Receiver<u64>,
        kept: &mut Kept,
    ) -> Session {
        let mut first_set = None;
        let beat_hint = BeatHint::default();
        let end = self
            .serve(connector, reconnect, kept, &mut first_set, &beat_hint)
            .await;
        let moved = end
            .status()
            .and_then(|s| refusal(s, self.loopback))
            .and_then(|r| r.address)
            .or_else(|| beat_hint.get());
        Session {
            end,
            first_set,
            moved,
        }
    }

    /// A session's calls, as the agent's (#503): a reader takes every message of the `Sync`
    /// stream as it comes, checks each set and publishes the newest; a worker sends the reports of
    /// the newest set, one pass at a time, so a report the controller is slow to answer never
    /// stops the stream being read. `first_set` is set when its first set arrives.
    async fn serve(
        &self,
        connector: &torngat_agent::Connector,
        mut reconnect: watch::Receiver<u64>,
        kept: &mut Kept,
        first_set: &mut Option<Instant>,
        beat_hint: &BeatHint,
    ) -> End {
        let stats = &*self.shared.stats;
        let started = Instant::now();
        self.view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .begin_session(started);
        stats.tick("connect.attempt");
        let mut client = match connector.connect().await {
            Ok(c) => {
                stats.time("connect", started.elapsed());
                c
            }
            Err(e) => {
                stats.count(&format!("connect.err.{}", connect_error(&e.to_string())));
                return End::Connect;
            }
        };
        let register = RegisterRequest {
            api_version: API_VERSION.into(),
            node_status_json: self.status.to_string().into_bytes(),
            // This release's numbers, as the agent announces them.
            protocol: torngat_proto::CONTROL_PROTOCOL,
            protocol_oldest: torngat_proto::CONTROL_PROTOCOL_OLDEST,
        };
        if let Err(e) = timed(stats, "register", client.register(register)).await {
            return e;
        }
        let mut hb = client.clone();
        let hb_stats = self.shared.stats.clone();
        let beat = kept.synced.heartbeats();
        let (hint, loopback) = (beat_hint.clone(), self.loopback);
        let _heartbeat = Aborting(tokio::spawn(async move {
            tokio::time::sleep(phase_of(torngat_agent::HEARTBEAT_EVERY, spread_seed())).await;
            loop {
                let sent = timed_status(&hb_stats, "heartbeat", hb.heartbeat(beat())).await;
                hint.note(&sent, loopback);
                tokio::time::sleep(torngat_agent::HEARTBEAT_EVERY).await;
            }
        }));
        let opened = Instant::now();
        let pages = kept.synced.open();
        let mut sets = match timed(stats, "sync.open", client.sync(tokio_stream::iter(pages))).await
        {
            Ok(r) => r.into_inner(),
            Err(e) => return e,
        };
        let (answers, answers_rx) = tokio::sync::mpsc::channel(4);
        let mut requests = match timed(
            stats,
            "requests.open",
            client.requests(tokio_stream::wrappers::ReceiverStream::new(answers_rx)),
        )
        .await
        {
            Ok(r) => r.into_inner(),
            Err(e) => return e,
        };
        // The newest set, for the worker; `None` until the first comparison is complete.
        let (views, mut view) = watch::channel(None::<Arc<Set>>);
        // A report pass is in flight: messages read meanwhile are counted.
        let reporting = std::sync::atomic::AtomicBool::new(false);
        let reader = async {
            // Dropped with the reader: the worker then begins no other pass.
            let views = views;
            loop {
                tokio::select! {
                    down = sets.message() => {
                        let down = match down {
                            Ok(Some(d)) => d,
                            Ok(None) => return End::Closed("sync"),
                            Err(s) => {
                                if torngat_agent::synced::is_compare_again(&s) {
                                    stats.count("sync.compare_again");
                                }
                                return End::Rpc("sync", s);
                            }
                        };
                        stats.count("sync.messages");
                        if reporting.load(std::sync::atomic::Ordering::Relaxed) {
                            stats.count("sync.messages_while_reporting");
                        }
                        if let Err(e) = kept.synced.apply(down) {
                            stats.fail(format!("{}: a message is refused: {e}", self.name));
                            return End::Undecodable;
                        }
                        // During a comparison: once it ends.
                        let Some(lists) = kept.synced.lists() else { continue };
                        if first_set.is_none() {
                            *first_set = Some(Instant::now());
                            stats.time("sync.first_compared", opened.elapsed());
                            stats.time("session.first_set", started.elapsed());
                            stats.tick("first_set");
                            if let Some(d) = kept.down_since.take() {
                                stats.time("session.gap", d.elapsed());
                            }
                        }
                        // The controllers to follow, as the agent takes them (a list that fails
                        // its checks is ignored whole).
                        if let Some(json) = &lists.controllers {
                            match take_list(json, self.loopback) {
                                Ok(list) => kept.list = list,
                                Err(_) => stats.count("controllers.list_refused"),
                            }
                        }
                        let Some(instances) = self.take(&lists) else {
                            return End::Undecodable;
                        };
                        let holds = kept.synced.holds().and_then(|j| {
                            let h: NodeHolds = serde_json::from_slice(j).ok()?;
                            h.validate().is_ok().then_some(h)
                        });
                        if holds.is_none() {
                            stats.count("sync.no_holds");
                        }
                        views.send_replace(Some(Arc::new(Set { instances, holds })));
                    }
                    r = requests.message() => match r {
                        // Nothing runs here: every request is answered as failed.
                        Ok(Some(r)) => {
                            let a = NodeAnswer { id: r.id, answer: Some(node_answer::Answer::Failed(Failed {})) };
                            if answers.send(a).await.is_err() {
                                return End::Closed("requests");
                            }
                        }
                        Ok(None) => return End::Closed("requests"),
                        Err(s) => return End::Rpc("requests", s),
                    },
                }
            }
        };
        // `None` once the reader ended: the pass in flight ends, and no other begins.
        let worker = async {
            let mut reported = std::collections::HashMap::new();
            let mut holdback = HeldBack::default();
            // The latest set, reported again once reports held back may go.
            let mut set = Arc::new(Set::default());
            let mut flapping = None;
            loop {
                let held_until = holdback.until();
                tokio::select! {
                    changed = view.changed() => if changed.is_err() {
                        return None;
                    },
                    () = tokio::time::sleep_until(held_until.unwrap_or_else(tokio::time::Instant::now)),
                        if held_until.is_some() => holdback.release(),
                }
                // As the agent: once the reader ended (its stream lost, or the controller no longer
                // leads), no other pass begins, whatever woke the worker.
                if view.has_changed().is_err() {
                    return None;
                }
                let latest = view.borrow_and_update().clone();
                if let Some(latest) = latest {
                    set = latest;
                }
                if let (Some(flap), None, Some(i)) = (self.flap, &flapping, set.instances.first()) {
                    flapping = Some(flap_tasks(
                        flap,
                        &client,
                        i,
                        &self.status,
                        &self.shared.stats,
                    ));
                }
                reporting.store(true, std::sync::atomic::Ordering::Relaxed);
                let r = report(&client, &set, &mut reported, &mut holdback, stats).await;
                reporting.store(false, std::sync::atomic::Ordering::Relaxed);
                if let Err(e) = r {
                    return Some(e);
                }
            }
        };
        tokio::pin!(reader, worker);
        tokio::select! {
            biased;
            _ = reconnect.changed() => End::Forced,
            end = &mut reader => {
                // As the agent: the report pass in flight ends first (its answer, or a
                // refusal), then the session, with the reader's end.
                if reporting.load(std::sync::atomic::Ordering::Relaxed) {
                    stats.count("session.end_waits_for_report");
                }
                tokio::select! {
                    _ = &mut worker => {}
                    _ = reconnect.changed() => return End::Forced,
                }
                end
            }
            // The worker returns `None` only once the reader ended, which the arm above takes
            // first (`biased`): `End::Closed("sync")` is never reached.
            end = &mut worker => end.unwrap_or(End::Closed("sync")),
        }
    }

    /// Checks what the node is wanted to hold and records what it delivered; its instances, or
    /// `None` if one does not decode (the agent ends its session then).
    fn take(&self, lists: &torngat_agent::synced::Lists) -> Option<Vec<Instance>> {
        let stats = &self.shared.stats;
        if lists.storage.is_none() {
            stats.count("sync.no_storage");
        }
        if lists.networks.is_none() {
            stats.count("sync.no_networks");
        }
        let instances = match lists
            .instances
            .iter()
            .map(|b| serde_json::from_slice::<Instance>(b))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(i) => i,
            Err(e) => {
                stats.fail(format!("{}: an instance does not decode: {e}", self.name));
                return None;
            }
        };
        let now = OffsetDateTime::now_utc();
        let (delivered, failures) = self
            .view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(&self.name, &instances, now, self.shared.since);
        for d in delivered {
            match (d.created, d.after) {
                (true, Some(t)) => stats.time("delivery.create", t),
                (false, Some(t)) => stats.time("delivery.update", t),
                (_, None) => {}
            }
        }
        for f in failures {
            stats.fail(f);
        }
        Some(instances)
    }
}

/// Reports each instance once per generation and session, as the agent does after it reconciled
/// (running if it should run, stopped otherwise: also once it is being deleted, so that the
/// controller can remove it). A refused report concerns that instance only; one refused for the
/// write budget is held back as the agent holds it back (`holdback`; the report that newly confirms
/// a delete never is) and counted; another error ends the session.
async fn report(
    client: &ControlClient<Channel>,
    set: &Set,
    reported: &mut std::collections::HashMap<uuid::Uuid, (u64, &'static str)>,
    holdback: &mut HeldBack,
    stats: &Stats,
) -> Result<(), End> {
    let send = |r| {
        let mut c = client.clone();
        async move { c.report_instance(r).await }
    };
    report_with(set, reported, holdback, stats, send).await
}

/// [`report`], each report sent with `send`.
async fn report_with<F>(
    set: &Set,
    reported: &mut std::collections::HashMap<uuid::Uuid, (u64, &'static str)>,
    holdback: &mut HeldBack,
    stats: &Stats,
    send: impl Fn(InstanceReport) -> F,
) -> Result<(), End>
where
    F: std::future::Future<Output = Result<tonic::Response<ReportResponse>, tonic::Status>>,
{
    for i in &set.instances {
        let (phase, message) = state(i, set.holds.as_ref());
        let now = (i.metadata.generation, phase);
        let last = reported.get(&i.metadata.uid);
        // As the agent: only the report that newly confirms a delete gives back.
        let gives_back = torngat_agent::instance_gives_back(i, phase, last.map(|&(g, p)| (p, g)));
        if last == Some(&now) || !holdback.allows(gives_back, tokio::time::Instant::now()) {
            continue;
        }
        let r = timed_status(
            stats,
            "report_instance",
            send(instance_report(i, phase, message.into())),
        )
        .await;
        match r {
            Ok(_) => {
                holdback.taken();
                reported.insert(i.metadata.uid, now);
            }
            Err(s) if holdback.refused(&s, tokio::time::Instant::now(), spread_seed()) => {
                stats.count("report_instance.refused");
            }
            Err(s)
                if matches!(
                    s.code(),
                    tonic::Code::InvalidArgument
                        | tonic::Code::PermissionDenied
                        | tonic::Code::NotFound
                ) => {}
            Err(s) => return Err(End::Rpc("report_instance", s)),
        }
    }
    Ok(())
}

/// What the agent reports of `i` once it reconciled it: stopped if it should not run (also once it
/// is being deleted), running otherwise.
fn phase(i: &Instance) -> &'static str {
    match i.spec.power_state {
        _ if i.metadata.delete_time.is_some() => "stopped",
        PowerState::Running => "running",
        PowerState::Stopped => "stopped",
    }
}

/// [`phase`] under the operator's freezes `holds`, with the message the agent reports it with
/// ([`torngat_agent::holds`]): a frozen instance is stopped, and none starts while the node was not
/// told what is frozen.
fn state(i: &Instance, holds: Option<&NodeHolds>) -> (&'static str, &'static str) {
    use torngat_agent::holds::{FROZEN, NOT_TOLD};
    match (phase(i), holds) {
        (phase, _) if i.metadata.delete_time.is_some() => (phase, ""),
        (_, Some(h)) if h.covers(&i.metadata.scope) => ("stopped", FROZEN),
        ("running", None) => ("starting", NOT_TOLD),
        (phase, _) => (phase, ""),
    }
}

fn instance_report(i: &Instance, phase: &str, message: String) -> InstanceReport {
    let (org, project) = match &i.metadata.scope {
        torngat_api::Scope::Project { org, project } => (org.to_string(), project.to_string()),
        _ => Default::default(),
    };
    InstanceReport {
        org,
        project,
        name: i.metadata.name.to_string(),
        uid: i.metadata.uid.to_string(),
        phase: phase.into(),
        observed_generation: i.metadata.generation,
        runtime: "qemu".into(),
        message,
    }
}

/// Starts the flapping: `flap.concurrency` tasks that each change the node's reports as fast as
/// the controller answers, until the session ends.
fn flap_tasks(
    flap: Flap,
    client: &ControlClient<Channel>,
    instance: &Instance,
    status: &serde_json::Value,
    stats: &Arc<Stats>,
) -> Vec<Aborting> {
    let n = Arc::new(std::sync::atomic::AtomicU64::new(0));
    (0..flap.concurrency)
        .map(|_| {
            let (mut client, instance, mut status, stats, n) = (
                client.clone(),
                instance.clone(),
                status.clone(),
                stats.clone(),
                n.clone(),
            );
            Aborting(tokio::spawn(async move {
                loop {
                    let k = n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let r = match flap.kind {
                        FlapKind::Report => {
                            let report = instance_report(&instance, "running", format!("flap {k}"));
                            timed(&stats, "flap.report", client.report_instance(report))
                                .await
                                .map(drop)
                        }
                        FlapKind::Register => {
                            status["agent_version"] = format!("loadtest-flap-{k}").into();
                            let r = RegisterRequest {
                                api_version: API_VERSION.into(),
                                node_status_json: status.to_string().into_bytes(),
                                protocol: torngat_proto::CONTROL_PROTOCOL,
                                protocol_oldest: torngat_proto::CONTROL_PROTOCOL_OLDEST,
                            };
                            timed(&stats, "flap.register", client.register(r))
                                .await
                                .map(drop)
                        }
                    };
                    if r.is_err() {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }))
        })
        .collect()
}

/// A connection error's kind, without its text (which can be long).
fn connect_error(text: &str) -> &'static str {
    if text.contains("refused") {
        "refused"
    } else if text.contains("reset") {
        "reset"
    } else if text.contains("timed out") || text.contains("deadline") {
        "timeout"
    } else if text.contains("eof") || text.contains("closed") {
        "closed"
    } else {
        "other"
    }
}

/// What a fake node registers with: one NUMA node of `memory_mib`, so that it fits exactly
/// `memory_mib / instance_mib` instances. Its compute side `active` from the start, so that
/// `compute`, given through the API, is `ready` and takes instances (#167 PR 6: a role takes work
/// only when `ready`); it keeps no instance until it is given some.
pub fn status(memory_mib: u64, cert_not_after: Option<OffsetDateTime>) -> serde_json::Value {
    let mut s = serde_json::json!({
        "agent_version": "loadtest",
        "compute": {"state": "active", "instances": 0},
        "inventory": {
            "arch": "x86_64",
            "numa_nodes": [{"id": 0, "cpus": (0..64).collect::<Vec<u32>>(), "memory_bytes": memory_mib << 20}],
        },
    });
    if let Some(t) = cert_not_after.and_then(|t| {
        t.format(&time::format_description::well_known::Rfc3339)
            .ok()
    }) {
        s["held_certificate_expire_time"] = t.into();
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The waits are the agent's: under a cap of 1 s doubling to 20 s, and back to 1 s only after a
    /// session that got its set and lasted two minutes.
    #[test]
    fn the_waits_are_the_agents() {
        let mut waits = Backoff::new(Policy::AGENT);
        let longest = |w: &mut Backoff, held| next_wait(w, held, u64::MAX);
        let grown: Vec<u64> = (0..6)
            .map(|_| longest(&mut waits, None).as_secs_f64().ceil() as u64)
            .collect();
        assert_eq!(grown, [1, 2, 4, 8, 16, 20]);
        // A session that lasted less than the policy's healthy time does not reset it.
        assert!(longest(&mut waits, Some(Duration::from_secs(119))) > Duration::from_secs(19));
        assert!(longest(&mut waits, Some(Duration::from_secs(120))) < Duration::from_secs(1));
        // The first wait is a draw, not zero: nodes started together do not arrive together.
        let mut fresh = Backoff::new(Policy::AGENT);
        assert!(next_wait(&mut fresh, None, u64::MAX / 2) > Duration::from_millis(400));
        assert_eq!(next_wait(&mut fresh, None, 0), Duration::ZERO);
    }

    #[test]
    fn the_registered_status_is_a_valid_node_status() {
        let t = OffsetDateTime::now_utc();
        let s: torngat_api::node::NodeStatus =
            serde_json::from_value(status(640 * 1024, Some(t))).unwrap();
        s.validate().unwrap();
        let mib: u64 = s
            .inventory
            .numa_nodes
            .iter()
            .map(|n| n.memory_bytes >> 20)
            .sum();
        assert_eq!(mib, 640 * 1024);
        assert!(s.held_certificate_expire_time.is_some());
    }

    /// An instance being deleted is reported stopped, at its generation, whatever its power state:
    /// what lets the controller remove it.
    #[test]
    fn an_instance_being_deleted_is_reported_stopped() {
        let mut i: Instance = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "a", "scope": {"kind": "project", "org": "acme", "project": "web"},
                         "uid": uuid::Uuid::now_v7(), "generation": 2},
            "spec": {"vcpus": 1, "memory_mib": 64},
        }))
        .unwrap();
        assert_eq!(phase(&i), "running");
        i.metadata.delete_time = Some(OffsetDateTime::now_utc());
        assert_eq!(phase(&i), "stopped");
        let r = instance_report(&i, phase(&i), String::new());
        assert_eq!((r.phase.as_str(), r.observed_generation), ("stopped", 2));
    }

    /// As the agent (#552): an instance of a frozen project is reported stopped with the fixed
    /// message, at its generation; one being deleted as without a freeze; and without a word on
    /// the freezes, none runs.
    #[test]
    fn a_frozen_instance_is_reported_stopped() {
        use torngat_agent::holds::{FROZEN, NOT_TOLD};
        let mut i: Instance = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "a", "scope": {"kind": "project", "org": "acme", "project": "web"},
                         "uid": uuid::Uuid::now_v7(), "generation": 2},
            "spec": {"vcpus": 1, "memory_mib": 64},
        }))
        .unwrap();
        let holds = |org: &str| -> NodeHolds {
            serde_json::from_value(serde_json::json!({
                "v": 1, "orgs": [{"org": org, "level": "stopped"}], "projects": []}))
            .unwrap()
        };
        assert_eq!(state(&i, Some(&holds("globex"))), ("running", ""));
        assert_eq!(state(&i, Some(&holds("acme"))), ("stopped", FROZEN));
        assert_eq!(state(&i, None), ("starting", NOT_TOLD));
        i.metadata.delete_time = Some(OffsetDateTime::now_utc());
        assert_eq!(state(&i, Some(&holds("acme"))), ("stopped", ""));
        assert_eq!(state(&i, None), ("stopped", ""));
    }

    /// A report refused for the write budget does not end the session; it is counted, not marked
    /// as sent, and held back with the others until the hint is over, except the report that newly
    /// confirms a delete.
    #[tokio::test(start_paused = true)]
    async fn a_refused_report_is_counted_and_held_back() {
        let instance = |deleting: bool| {
            let mut i: Instance = serde_json::from_value(serde_json::json!({
                "metadata": {"name": "a", "scope": {"kind": "project", "org": "acme", "project": "web"},
                             "uid": uuid::Uuid::now_v7(), "generation": 1},
                "spec": {"vcpus": 1, "memory_mib": 64},
            }))
            .unwrap();
            if deleting {
                i.metadata.delete_time = Some(OffsetDateTime::now_utc());
            }
            i
        };
        let (one, two) = (instance(false), instance(true));
        let stats = Stats::default();
        let mut reported = std::collections::HashMap::new();
        let mut holdback = HeldBack::default();
        let sent = Mutex::new(Vec::new());
        // Refuses the first report with a hint of 3 s, takes the others.
        let send = |r: InstanceReport| {
            let mut sent = sent.lock().unwrap();
            sent.push(r.uid.clone());
            let answer = if sent.len() == 1 {
                let mut s = tonic::Status::resource_exhausted("too many writes");
                s.metadata_mut()
                    .insert(torngat_proto::leader::RETRY_AFTER, "3000".parse().unwrap());
                Err(s)
            } else {
                Ok(tonic::Response::new(ReportResponse {}))
            };
            std::future::ready(answer)
        };
        let uids = || sent.lock().unwrap().clone();
        let (a, b) = (one.metadata.uid.to_string(), two.metadata.uid.to_string());
        let both = Set {
            instances: vec![one.clone(), two.clone()],
            holds: Some(NodeHolds::default()),
        };
        report_with(&both, &mut reported, &mut holdback, &stats, send)
            .await
            .unwrap();
        // One refused; the one being deleted sent all the same.
        assert_eq!(uids(), [a.clone(), b.clone()]);
        assert!(!reported.contains_key(&one.metadata.uid));
        // Held back until the hint is over.
        report_with(&both, &mut reported, &mut holdback, &stats, send)
            .await
            .unwrap();
        assert_eq!(uids().len(), 2);
        tokio::time::advance(Duration::from_millis(3750)).await;
        report_with(&both, &mut reported, &mut holdback, &stats, send)
            .await
            .unwrap();
        assert_eq!(uids(), [a.clone(), b, a]);
        assert!(reported.contains_key(&one.metadata.uid));
        let counts = stats.rotate("next").counts;
        assert_eq!(counts.get("report_instance.refused"), Some(&1));
    }

    use crate::fake::{Fake, Mode, Pki, controllers, instance};
    use torngat_proto::v1::Kind;

    /// Fake node `name` dialing `control`, its view and its stats; keep the sender alive (a
    /// dropped one would end every session at once).
    fn fake_node(
        pki: &Pki,
        name: &str,
        control: std::net::SocketAddr,
    ) -> (
        FakeNode,
        Arc<Mutex<NodeView>>,
        Arc<Stats>,
        watch::Sender<u64>,
    ) {
        let cfg = pki.node(name, control);
        let stats = Arc::new(Stats::default());
        let view = Arc::new(Mutex::new(NodeView::default()));
        let (tx, reconnect) = watch::channel(0);
        let node = FakeNode {
            name: name.into(),
            connector: torngat_agent::Connector::new(&cfg).unwrap(),
            policy: cfg.reconnect,
            status: status(640 * 1024, None),
            view: view.clone(),
            shared: Shared {
                stats: stats.clone(),
                reconnect,
                since: OffsetDateTime::now_utc(),
            },
            flap: None,
            loopback: true,
        };
        (node, view, stats, tx)
    }

    /// Waits until `f` holds, at most 15 s.
    async fn until(what: &str, f: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !f() {
            assert!(Instant::now() < deadline, "not in time: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn holds(view: &Mutex<NodeView>, uid: uuid::Uuid) -> bool {
        view.lock().unwrap().current.contains_key(&uid)
    }

    /// Two controllers that list each other, each with instance `uid` on `n1`.
    async fn two_controllers(pki: &Pki, uid: uuid::Uuid) -> (Fake, Fake) {
        let (a, b) = (Fake::start(pki).await, Fake::start(pki).await);
        let list = controllers(&[a.addr, b.addr]);
        for f in [&a, &b] {
            f.put(Kind::Controllers, "", 1, list.clone());
            f.put(
                Kind::Instance,
                &uid.to_string(),
                1,
                instance("n1", "a", uid),
            );
        }
        (a, b)
    }

    /// #156, Q455 a: as the agent since #503, a node whose report the controller does not answer
    /// still reads its stream: a change sent meanwhile reaches its set.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_stream_is_read_while_a_report_is_pending() {
        let pki = Pki::new();
        let a = Fake::start(&pki).await;
        let (one, two) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        a.put(
            Kind::Instance,
            &one.to_string(),
            1,
            instance("n1", "a", one),
        );
        a.hold_reports(true);
        let (node, view, stats, _keep) = fake_node(&pki, "n1", a.addr);
        let _run = Aborting(tokio::spawn(node.run()));
        until("the first report arrives", || a.reports().0 == 1).await;
        a.put(
            Kind::Instance,
            &two.to_string(),
            2,
            instance("n1", "b", two),
        );
        until("the change sent during the report is read", || {
            holds(&view, two)
        })
        .await;
        assert_eq!(a.reports(), (1, 0), "the first report is still unanswered");
        let counts = stats.rotate("next").counts;
        assert!(
            counts.get("sync.messages_while_reporting").copied() >= Some(1),
            "{counts:?}"
        );
        // Answered: the second instance is reported too.
        a.hold_reports(false);
        until("both reported", || a.reports() == (2, 2)).await;
        // Nothing more: each is reported once.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(a.reports(), (2, 2));
    }

    /// An address nothing listens on.
    async fn closed() -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    }

    /// As the agent (#503): once the stream ended, the report pass in flight ends and no other
    /// begins, though a set came during that pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_report_pass_begins_once_the_stream_ended() {
        let pki = Pki::new();
        let a = Fake::start(&pki).await;
        let (one, two) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        a.put(
            Kind::Instance,
            &one.to_string(),
            1,
            instance("n1", "a", one),
        );
        a.hold_reports(true);
        let (node, view, stats, _keep) = fake_node(&pki, "n1", a.addr);
        let _run = Aborting(tokio::spawn(node.run()));
        until("the first report arrives", || a.reports().0 == 1).await;
        a.put(
            Kind::Instance,
            &two.to_string(),
            2,
            instance("n1", "b", two),
        );
        until("the change is read", || holds(&view, two)).await;
        a.set_mode(Mode::Moved(closed().await));
        until("the node read the stream's end", || {
            stats.counted("session.end_waits_for_report") == 1
        })
        .await;
        a.hold_reports(false);
        until("the report in flight is answered", || a.reports().1 == 1).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(a.reports(), (1, 1), "no pass after the stream ended");
    }

    /// #156, Q455 a: a controller that stops leading refuses the node with the leader's address:
    /// the node follows it at once and takes its set there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_follows_a_new_leader() {
        let pki = Pki::new();
        let one = uuid::Uuid::now_v7();
        let (a, b) = two_controllers(&pki, one).await;
        let (node, view, stats, _keep) = fake_node(&pki, "n1", a.addr);
        let _run = Aborting(tokio::spawn(node.run()));
        until("a set from the first controller", || {
            holds(&view, one) && a.compared() == 1
        })
        .await;
        assert_eq!(b.compared(), 0);
        a.set_mode(Mode::Moved(b.addr));
        until("a set from the new leader", || b.compared() == 1).await;
        let two = uuid::Uuid::now_v7();
        b.put(
            Kind::Instance,
            &two.to_string(),
            2,
            instance("n1", "b", two),
        );
        until("a change from the new leader", || holds(&view, two)).await;
        let counts = stats.rotate("next").counts;
        assert_eq!(counts.get("leader.followed"), Some(&1), "{counts:?}");
    }

    /// The leader a refusal named cannot serve yet (`UNAVAILABLE` with a retry hint, no refusal
    /// of a controller that does not lead): the node dials it again after a short wait, as the
    /// agent's round does, and takes its set there once it serves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hinted_leader_not_ready_yet_is_dialed_again() {
        let pki = Pki::new();
        let one = uuid::Uuid::now_v7();
        let (a, b) = two_controllers(&pki, one).await;
        b.set_mode(Mode::NotReady(5_000));
        let (node, view, stats, _keep) = fake_node(&pki, "n1", a.addr);
        let _run = Aborting(tokio::spawn(node.run()));
        until("a set from the first controller", || {
            holds(&view, one) && a.compared() == 1
        })
        .await;
        a.set_mode(Mode::Moved(b.addr));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        b.set_mode(Mode::Leads);
        until("a set from the new leader", || b.compared() == 1).await;
        let counts = stats.rotate("next").counts;
        assert_eq!(counts.get("leader.followed"), Some(&1), "{counts:?}");
        assert!(counts.get("round.again").copied() >= Some(1), "{counts:?}");
    }

    /// A heartbeat refused with the leader's address is remembered: the session that ends next,
    /// without a hint of its own, is followed by a round that dials that leader first. The
    /// controllers send no list here: only the heartbeat's hint leads to the leader.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_heartbeat_refused_with_a_leader_is_followed() {
        let pki = Pki::new();
        let one = uuid::Uuid::now_v7();
        let (a, b) = (Fake::start(&pki).await, Fake::start(&pki).await);
        for f in [&a, &b] {
            f.put(
                Kind::Instance,
                &one.to_string(),
                1,
                instance("n1", "a", one),
            );
        }
        let (node, view, stats, _keep) = fake_node(&pki, "n1", a.addr);
        let _run = Aborting(tokio::spawn(node.run()));
        until("a set from the first controller", || {
            holds(&view, one) && a.compared() == 1
        })
        .await;
        a.set_mode(Mode::BeatMoved(b.addr));
        until("a heartbeat refused", || a.beats_refused() >= 1).await;
        a.set_mode(Mode::Gone);
        until("a set from the leader the heartbeat named", || {
            b.compared() == 1
        })
        .await;
        let counts = stats.rotate("next").counts;
        assert_eq!(counts.get("leader.followed"), Some(&1), "{counts:?}");
    }

    /// #156, Q455 a: the controller the node talks to goes away (no hint): its next round tries
    /// the other controllers of its list, and the node takes its set there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_moves_on_when_its_controller_goes_away() {
        let pki = Pki::new();
        let one = uuid::Uuid::now_v7();
        let (a, b) = two_controllers(&pki, one).await;
        let (node, view, _stats, _keep) = fake_node(&pki, "n1", a.addr);
        let _run = Aborting(tokio::spawn(node.run()));
        until("a set from the first controller", || {
            holds(&view, one) && a.compared() == 1
        })
        .await;
        a.set_mode(Mode::Gone);
        until("a set from the other controller", || b.compared() == 1).await;
    }
}
