//! One connected session: its reader and its worker.

use crate::certs::{held_expiry, keep_certificate_renewed};
use crate::kept::{Aborting, FENCE_EVERY, Kept};
use crate::reconcile::{Reported, locked, one_ended, reconcile};
use crate::register::{
    Voter, next_down, no_stream_why, refresh_inventory, register_at_start, speaks_of, take_stream,
};
use crate::requests::answer_requests;
use crate::storage::{Crypt, Drivers};
use crate::{
    AgentConfig, AgentError, Connector, HEARTBEAT_EVERY, Runtime, STORAGE_RETRY, Storage, backoff,
    budget, controllers, holds, import, inventory, net, storage, sync, synced,
};
use std::collections::BTreeSet;
use std::time::Duration;
use torngat_api::Scope;
use torngat_api::compute::Instance;
use torngat_api::image::{Image, image_volume, staging_volume};
use torngat_proto::protocol::{Mismatch, Speaks};
use torngat_proto::v1::*;

/// How long the very first session of the agent waits for the host status before it registers
/// without it (the image's programs answer in milliseconds; each may take up to 10 seconds when
/// something is wrong). Later sessions register with the host status last reported, at once.
const FIRST_HOST_WAIT: Duration = Duration::from_secs(5);

/// What the controller wants on this node, as the session's reader publishes it for its worker
/// (#503): built whole from one [`Synced::lists`](crate::Synced::lists) at each publication, never
/// patched.
#[derive(Debug)]
pub(crate) struct View {
    /// The stream it comes from, numbered across the agent's run ([`Kept::stream_opened`]): a
    /// new one has its reports sent again.
    pub(crate) stream: u64,
    pub(crate) instances: Vec<Instance>,
    /// The operator's suspensions as the node was told them when it was published ([`holds`]).
    pub(crate) holds: holds::Holds,
    /// `None`: storage is left alone. Shared with the storage steps that take this view
    /// ([`storage_view`]).
    pub(crate) assigned: Option<std::sync::Arc<storage::Assigned>>,
    /// The networks last sent that could be read; `None` until told, or while the controller
    /// cannot read them.
    pub(crate) networks: Option<std::sync::Arc<torngat_api::network::NodeNetworks>>,
    /// What the leader tells the node of its membership of the store (JSON of
    /// `torngat_api::node::MemberInstruction`, `None` for nothing); `None` on a voter's stream,
    /// whose word is not taken for it. Taken for the node's streams by the reader
    /// ([`Kept::told`]); its hook is called by the worker, after the restart check and the ready
    /// marker, as before.
    pub(crate) member: Option<Option<Vec<u8>>>,
}

/// Storage's view for its next step (#503): what the newest view assigns, while the reader runs
/// and that view is of `stream`, the stream of the worker's pass (a view of a new stream waits
/// for the worker, which sends its reports again first). `None`: no step begins, the pass's
/// storage part ends; the worker takes the newest view at its next wake-up.
fn storage_view(
    views: &tokio::sync::watch::Receiver<Option<std::sync::Arc<View>>>,
    stream: u64,
) -> Option<std::sync::Arc<storage::Assigned>> {
    // The reader ended: its last view is the worker's to take, not a step's.
    views.has_changed().ok()?;
    let newest = views.borrow();
    let v = newest.as_ref().filter(|v| v.stream == stream)?;
    v.assigned.clone()
}

/// What wakes the session's worker (#503): one kind of event, whatever its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    /// The reader published: a view, or "no view".
    View,
    /// The retry tick ([`STORAGE_RETRY`]).
    Retry,
    /// An image step ended ([`import::Importer::notifier`]).
    StepDone,
    /// Reports held back may go again ([`budget`]).
    HoldOver,
    /// A forced sweep ended ([`sweep`](crate::sweep)).
    SweepEnded,
    /// The reader ended: no other pass begins.
    Ended,
}

impl Wake {
    /// The next event for the worker: of the views it reads (`views`), the retry tick while
    /// `retrying`, an image step's end (`step_done`), the end of a hold of its reports
    /// (`held_until`), a forced sweep's end (`kept`).
    async fn next(
        views: &mut tokio::sync::watch::Receiver<Option<std::sync::Arc<View>>>,
        retry: &mut tokio::time::Interval,
        retrying: bool,
        step_done: &tokio::sync::Notify,
        held_until: Option<tokio::time::Instant>,
        kept: &Kept,
    ) -> Wake {
        tokio::select! {
            changed = views.changed() => match changed {
                Ok(()) => Wake::View,
                Err(_) => Wake::Ended,
            },
            _ = retry.tick(), if retrying => Wake::Retry,
            () = step_done.notified() => Wake::StepDone,
            () = tokio::time::sleep_until(held_until.unwrap_or_else(tokio::time::Instant::now)),
                if held_until.is_some() => Wake::HoldOver,
            () = kept.0.sweeps.ended() => Wake::SweepEnded,
        }
    }
}

/// How a [`session`] ended.
#[derive(Debug)]
pub struct Ended {
    /// When the session's stream first reached `Compared`; `None` if it did not.
    pub first_set: Option<std::time::Instant>,
    /// Why it ended: `Ok` when the controller ended the stream.
    pub result: Result<(), AgentError>,
    /// The controller, or the node itself (a gap in the numbering), asked for a new comparison.
    pub compare_again: bool,
    /// The leader a refusal of this controller named (it no longer leads): the session's end, or
    /// its last heartbeat refused.
    pub refused: Option<std::net::SocketAddr>,
    /// Whether the node runs its guest paths changed ([`Kept::must_restart`]): the agent is to
    /// start again.
    pub roles_changed: bool,
}

/// One connected session: register, heartbeat, open the `Sync` stream and follow it.
pub async fn session<R: Runtime, D: Drivers, C: Crypt, T: import::ImageTool, N: net::Network>(
    connector: &Connector,
    cfg: &AgentConfig,
    runtime: &R,
    storage: &mut Storage<D, C>,
    importer: &mut import::Importer<T>,
    network: &mut N,
    kept: &Kept,
) -> Ended {
    let mut first_set = None;
    let mut compare_again = false;
    let mut roles_changed = false;
    let loopback = cfg.follow.as_ref().is_some_and(|f| f.loopback);
    // The leader the last refused heartbeat named.
    let refused_beat = controllers::BeatHint::default();
    // What the node holds from the controller, kept across sessions.
    let mut synced = kept.0.synced.lock().await;
    let synced = &mut *synced;
    let speaks = speaks_of(cfg);
    synced.set_speaks(speaks);
    let result = async {
        let step_done = importer.notifier();
        let mut client = connector.connect().await?;
        let mut status = inventory::collect(env!("CARGO_PKG_VERSION"));
        status.inventory.devices = kept.disks();
        status.held_certificate_expire_time = held_expiry(cfg);
        status.compute = kept.compute_report();
        // The host status last reported, as the disks: a reconnect (a controller restarted) sends
        // what the controller had, and the refresh sends only what changed since. The very first
        // session reads it, for a few seconds at most, and otherwise registers without it once.
        let reported = kept.0.reported_host.lock().ok().and_then(|h| h.clone());
        status.host = match reported {
            Some(host) => host,
            None => tokio::time::timeout(FIRST_HOST_WAIT, kept.host())
                .await
                .unwrap_or_default(),
        };
        let answer =
            register_at_start(&mut client, &serde_json::to_vec(&status)?, speaks).await?;
        // The controller's control protocol numbers, judged before anything else of the session
        // starts: with none in common (or not of their form) it ends here, before its first
        // heartbeat, its renewal, `Sync` and `Requests`.
        let theirs = Speaks {
            own: answer.protocol,
            oldest: answer.protocol_oldest,
        };
        let spoken = Mismatch::check(speaks, theirs.own, theirs.oldest)
            .map_err(AgentError::ControlProtocol)?;
        tracing::info!(controller = %connector.addr(), session = spoken, speaks = %theirs,
            "control protocol of this session (what this controller speaks)");
        kept.reported(&status);
        // An older controller tells none: then no volume is granted to this node.
        let me = uuid::Uuid::parse_str(&answer.node_uid).ok();
        // Renewed over this connection; used from the next one on.
        let _renewal = Aborting(tokio::spawn(keep_certificate_renewed(
            client.clone(),
            cfg.clone(),
        )));
        // Disks wear and fail while the node runs.
        let _inventory = Aborting(tokio::spawn(refresh_inventory(
            client.clone(),
            status,
            kept.clone(),
            cfg.clone(),
        )));

        // The voter whose stream the node takes (#144 7d), chosen from its kept list; `None`:
        // this session's controller, the leader.
        let chosen = cfg
            .follow
            .as_ref()
            .and_then(|f| kept.choose(f, connector.peer()));
        // The stream is on a voter: the leader's heartbeats carry no stream (they count for
        // liveness only); that voter gets the stream's.
        let elsewhere = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(chosen.is_some()));

        let mut hb = client.clone();
        // Heartbeats keep going through transient errors (e.g. a controller leader change).
        // The first at a random point of the period (the registration counts as one), so that nodes
        // that connected together do not send them together. Each carries the stream's numbering
        // and digest as they are when it is sent.
        let beat = synced.heartbeats();
        let phase = backoff::phase(HEARTBEAT_EVERY, backoff::spread_seed());
        let refused = refused_beat.clone();
        let away = elsewhere.clone();
        let _heartbeat = Aborting(tokio::spawn(async move {
            tokio::time::sleep(phase).await;
            loop {
                let request = if away.load(std::sync::atomic::Ordering::SeqCst) {
                    HeartbeatRequest::default()
                } else {
                    beat()
                };
                let sent = hb.heartbeat(request).await;
                refused.note(&sent, loopback);
                if let Err(e) = sent {
                    tracing::warn!(error = %e, "heartbeat failed");
                }
                tokio::time::sleep(HEARTBEAT_EVERY).await;
            }
        }));

        // The inventory: what the node holds, by id and revision; on the voter chosen, else (or
        // when that voter gives no stream) on this session's connection.
        let (stream, mut voter) =
            take_stream(connector, kept, &mut client, synced, chosen, &elsewhere).await?;
        // `None` only while the next one opens: the one that ended is dropped first.
        let mut stream = Some(stream);
        // How the voter's stream ended, to be acted on before the next message.
        let mut voter_ended: Option<(bool, &'static str)> = None;
        // What the controller asks: answered alongside the sync stream.
        let (answers, answers_rx) = tokio::sync::mpsc::channel(4);
        let client_for_requests = client.clone();
        // A controller without them (older) still gets the node's work done.
        let mut requests = match client
            .requests(tokio_stream::wrappers::ReceiverStream::new(answers_rx))
            .await
        {
            Ok(r) => Some(r.into_inner()),
            Err(s) if s.code() == tonic::Code::Unimplemented => {
                tracing::warn!("the controller asks nothing of nodes: no console output");
                None
            }
            Err(s) => return Err(s.into()),
        };
        // The newest complete view, for the worker; "no view" (`None`) until a comparison is
        // complete. Only the latest value is kept: changes that come during a pass are one
        // wake-up of the worker.
        let (views, mut view) = tokio::sync::watch::channel(None::<std::sync::Arc<View>>);
        let listed = view.clone();
        let mut reader_client = client.clone();
        // The reader (#503): it takes in every message as it comes, does what the node keeps of
        // its controllers, fence and roles, and publishes the view. It never waits for a pass, and
        // takes no action on storage, instances or networks.
        let reader = async {
            // Dropped with the reader: the worker then begins no other pass.
            let views = views;
            // The fence of changes written at most once a second, the last one within a second.
            let mut fence_tick = tokio::time::interval(FENCE_EVERY);
            fence_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The number of the stream read now (the session's first, then each one reopened):
            // a view says from which it comes.
            let mut opened = kept.stream_opened();
            // The node's networks; `None` until told, or while the controller cannot read them.
            let mut networks: Option<std::sync::Arc<torngat_api::network::NodeNetworks>> = None;
            // A new stream to open in this session: on the voter at its address, or as at the
            // session's start (`None`).
            let mut reopen: Option<Option<std::net::SocketAddr>> = None;
            // The leader's stream ended asking for a new comparison, on a connection that still
            // works: a new stream at once in this session, at most once per
            // [`controllers::QUICK_SPACING`] (otherwise the session ends, and the node comes back
            // after its usual wait).
            let again_here = || {
                let here = kept.quick_at_once(true, std::time::Instant::now());
                if here {
                    tracing::info!(controller = %connector.addr(),
                        "the controller asked for a new comparison: a new stream in this session");
                }
                here.then(|| {
                    cfg.follow
                        .as_ref()
                        .and_then(|f| kept.choose(f, connector.peer()))
                })
            };
            loop {
                // The voter's stream ended: a new one there, or the stream from the leader, in
                // this session (#144 7d). The voter's connection and heartbeats end here, before
                // any new stream. A voter whose comparison is not complete in time is given up the
                // same way (Q218 a).
                if voter_ended.is_none()
                    && Voter::compare_by(&voter).is_some_and(|by| by <= tokio::time::Instant::now())
                {
                    voter_ended = Some((false, "no comparison in time"));
                }
                if let Some((again, why)) = voter_ended.take()
                    && let Some(addr) = voter.take().map(|v| v.addr)
                {
                    let again = kept.after_voter(addr, again, why) == controllers::AfterVoter::Again;
                    reopen = Some(again.then_some(addr));
                }
                // The new stream's handlers wait for its comparison, as at the start of a
                // session: the worker begins no pass meanwhile (the one in flight goes on).
                if let Some(to) = reopen.take() {
                    // The one that ended first (also one the node refused a message of).
                    stream = None;
                    views.send_replace(None);
                    networks = None;
                    let (s, v) =
                        take_stream(connector, kept, &mut reader_client, synced, to, &elsewhere)
                            .await?;
                    (stream, voter) = (Some(s), v);
                    opened = kept.stream_opened();
                }
                let compare_by = Voter::compare_by(&voter);
                tokio::select! {
                    biased;
                    down = next_down(&mut stream) => {
                        // On a voter's stream, any end costs only that stream: a new one, there
                        // or from the leader (Q33 a), never the session.
                        let down = match down {
                            Ok(Some(d)) => d,
                            // Ended without a status (the controller could not even queue its
                            // "compare again"): a new comparison, as asked.
                            Ok(None) if voter.is_some() => {
                                voter_ended = Some((true, "ended with no status"));
                                continue;
                            }
                            Ok(None) => {
                                if let Some(to) = again_here() {
                                    reopen = Some(to);
                                    continue;
                                }
                                compare_again = true;
                                return Ok(());
                            }
                            Err(s) if voter.is_some() => {
                                let again = synced::is_compare_again(&s);
                                voter_ended = Some((again, no_stream_why(&AgentError::Rpc(s))));
                                continue;
                            }
                            Err(s) => {
                                let again = synced::is_compare_again(&s);
                                if again && let Some(to) = again_here() {
                                    reopen = Some(to);
                                    continue;
                                }
                                compare_again = again;
                                return Err(s.into());
                            }
                        };
                        let applied = synced.apply(down).map(|actions| {
                            // The suspensions at once, also during a comparison: a pass in flight
                            // asks for them before each start ([`holds`]).
                            use sync::Action::{Apply, Removed};
                            use torngat_proto::v1::Kind::Holds;
                            if actions
                                .iter()
                                .any(|a| matches!(a, Apply(Holds, _) | Removed(Holds, _)))
                            {
                                kept.holds().take(synced.holds());
                            }
                        });
                        if let Err(e) = applied {
                            // A refused message changes nothing; a new stream compares again.
                            // A message out of order is the node asking for that at once.
                            let again = matches!(e, sync::SyncError::CompareAgain { .. });
                            // A `Start` refused for the control protocol is said by the round,
                            // at most once a minute (on a voter's stream, with its end).
                            if !matches!(e, sync::SyncError::ControlProtocol(_)) {
                                tracing::error!(error = %e, "a message from the controller is refused: the stream ends");
                            }
                            let e = AgentError::Sync(e);
                            if voter.is_some() {
                                voter_ended = Some((again, no_stream_why(&e)));
                                continue;
                            }
                            if again && let Some(to) = again_here() {
                                reopen = Some(to);
                                continue;
                            }
                            compare_again = again;
                            return Err(e);
                        }
                        // During a comparison only the state changes; a view is published once it
                        // is complete, and after each change.
                        let Some(lists) = synced.lists() else { continue };
                        if let Some(v) = voter.as_mut() {
                            v.compare_by = None;
                        }
                        // Its comparison done: the session counts as healthy from here.
                        let first = first_set.is_none();
                        if first {
                            first_set = Some(std::time::Instant::now());
                            kept.holds().compared();
                        }
                        // What it keeps of its controllers: the one that served it, the list,
                        // and what it acted on (at once for a comparison, else once a second).
                        if let Some(f) = &cfg.follow {
                            if first {
                                kept.set_last(connector.addr());
                            }
                            kept.take_list(f, lists.controllers.as_deref());
                            kept.keep_fence(f, synced.state().fence(), first);
                            // Its roles, kept. Whether they change its guest paths is decided by
                            // the worker when it takes this view, on the instances it has then
                            // (a pass in flight may start one).
                            kept.take_roles(f, lists.roles.as_deref());
                        }
                        // An undecodable entry (e.g. a newer controller) must not look "unassigned",
                        // or its workload would be stopped: give up on this session instead.
                        let instances = lists
                            .instances
                            .iter()
                            .map(|b| serde_json::from_slice::<Instance>(b))
                            .collect::<Result<Vec<_>, _>>()?;
                        let assigned = lists.storage.as_ref().and_then(|s| {
                            storage::Assigned::decode(s, storage::Assigned::instances(&instances), me)
                                .map(std::sync::Arc::new)
                        });
                        // Not held, or undecodable: the networks stay as they are.
                        if let Some(n) = &lists.networks {
                            match serde_json::from_slice(n) {
                                Ok(n) => networks = Some(std::sync::Arc::new(n)),
                                Err(e) => tracing::error!(error = %e, "undecodable networks: left as they are"),
                            }
                        }
                        // Its membership of the store, on a stream from the leader only: a voter's
                        // word is taken neither by the controller program (the hook, which acts on
                        // it) nor for its streams (Q175 a). Taken for its streams here, as read, so
                        // that a stream reopened while a pass runs is chosen with it. Told to join,
                        // its streams are the leader's from its next stream on (Q206 b), until the
                        // agent starts again (a daemon start reads the member section then); a
                        // comparison without the instruction (a join cancelled, or not sent for a
                        // while) does not undo that.
                        let member = voter.is_none().then_some(lists.member);
                        if let Some(member) = &member {
                            kept.told(member.as_deref());
                        }
                        views.send_replace(Some(std::sync::Arc::new(View {
                            stream: opened,
                            instances,
                            holds: kept.holds().clone(),
                            assigned,
                            networks: networks.clone(),
                            member,
                        })));
                    }
                    // The voter's comparison is late: given up at the loop's top.
                    () = tokio::time::sleep_until(compare_by.unwrap_or_else(tokio::time::Instant::now)),
                        if compare_by.is_some() => {}
                    _ = fence_tick.tick(), if cfg.follow.is_some() => {
                        if let Some(f) = &cfg.follow {
                            kept.keep_fence(f, synced.state().fence(), false);
                        }
                    }
                }
            }
        };
        // The worker: every action on storage, instances and networks, one pass at a time, each
        // on the view it started with.
        let worker = async {
            let mut reported = Reported::new();
            // Reports held back after the controller refused one ([`budget`]).
            let mut holdback = budget::HeldBack::default();
            let mut retry = tokio::time::interval_at(
                tokio::time::Instant::now() + STORAGE_RETRY,
                STORAGE_RETRY,
            );
            retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The view of the last pass; `None`: none, or none since a new stream (no pass).
            let mut current: Option<std::sync::Arc<View>> = None;
            // The stream that view comes from (`0`: none yet).
            let mut stream_of_view = 0;
            // Some instance waits for its disks or failed to start: tried again.
            let mut waiting = false;
            // A restart for its roles waits for its datapath's tables to be emptied ([`left`]):
            // the node starts nothing meanwhile.
            let mut leaving = false;
            // Its instances whose interfaces are another's on this node; `None`: not known (see
            // [`reconcile`]).
            let mut taken = Some(BTreeSet::new());
            let mut runs = kept.0.runs.lock().await;
            loop {
                let retrying = current.as_ref().is_some_and(|v| v.assigned.is_some())
                    || waiting
                    || !runs.is_empty();
                let wake = Wake::next(
                    &mut view,
                    &mut retry,
                    retrying,
                    &step_done,
                    holdback.until(),
                    kept,
                )
                .await;
                let mut changed = false;
                match wake {
                    // The reader ended, and its last view was taken.
                    Wake::Ended => return Ok(()),
                    Wake::View | Wake::Retry | Wake::StepDone => {}
                    // Reports held back may go again: a pass sends the latest state.
                    Wake::HoldOver => {
                        holdback.release();
                        changed = current.is_some();
                    }
                    // A forced sweep ended ([`sweep`]): the instances are looked at again, if the
                    // node knows which are assigned to it.
                    Wake::SweepEnded => changed = current.is_some(),
                }
                // The newest view, if one came since the last pass (a `View` wake has marked it
                // seen already). Once the reader ended, the last one it published is still taken,
                // up to its pass (what the node keeps of it: the ready marker, its membership),
                // and no other pass begins.
                let ended = view.has_changed().is_err();
                // Out of the holder first: its guard is not held across an await.
                let latest = {
                    let latest = view.borrow_and_update();
                    (latest.has_changed() || wake == Wake::View).then(|| latest.clone())
                };
                if let Some(latest) = latest {
                    match latest {
                        None => (current, waiting) = (None, false),
                        Some(v) => {
                            // A new stream (the session's first included): its reports are sent
                            // again, as in a new session (the controller may not hold them: a
                            // comparison after a restore).
                            if v.stream != stream_of_view {
                                stream_of_view = v.stream;
                                reported = Reported::new();
                                storage.new_session();
                            }
                            // Whether its roles change its guest paths, decided now, on the
                            // instances it has after the pass in flight: a change ends the session
                            // ([`left`]) before any pass acts on this view, and before the ready
                            // marker (the agent started again writes it). `leaving` follows the
                            // latest decision: one that no longer drops the guest paths
                            // (`compute` given back) releases its hold.
                            leaving = cfg.follow.is_some() && kept.must_restart(runtime);
                            if leaving && left(network, kept).await {
                                roles_changed = true;
                                return Ok(());
                            }
                            kept.mark_ready();
                            // The leader's word on its membership, acted on by the controller
                            // program (the hook) after the restart check and the ready marker.
                            if let (Some(member), Some(hook)) = (&v.member, &cfg.member) {
                                hook(member.clone());
                            }
                            changed = true;
                            current = Some(v);
                        }
                    }
                }
                if ended {
                    return Ok(());
                }
                let Some(v) = current.clone() else { continue };
                // Before any step that can fail or take long.
                network.forget_guests(&v.instances);
                // Storage first: it opens the disks that instances start with.
                // A volume opened or grown since: running instances get it.
                let mut disks_changed = false;
                if let Some(a) = &v.assigned {
                    // Copies first: one that ended is reported in this pass.
                    importer.fill(storage.fills(a)).await;
                    let errors = |u| importer.fill_error(u).map(str::to_owned);
                    // Each storage step on the newest view of this pass's stream (#503).
                    let newest = || storage_view(&view, stream_of_view);
                    disks_changed = storage
                        .reconcile(&mut client, newest, importer.filled(), errors, &mut holdback)
                        .await?;
                    let opened = |image: &Image, staging: bool| {
                        let n = &image.metadata.name;
                        let name = if staging {
                            staging_volume(n)
                        } else {
                            image_volume(n)
                        };
                        storage.image_volume(a, image, &name.ok()?)
                    };
                    // Images on the pass's view; their part of the pass begins only while storage
                    // would still begin a step (#503), checked once, here.
                    if storage_view(&view, stream_of_view).is_some() {
                        importer
                            .reconcile(&mut client, &a.images, &a.image_settings, opened, &mut holdback)
                            .await;
                    }
                }
                // The guest paths, only on a node that runs them ([`roles`]): without them
                // nothing is started, stopped or reported.
                if !runtime.guests() {
                    retry.reset();
                    continue;
                }
                let mut restart = false;
                if changed || waiting || disks_changed || one_ended(runtime, &runs).await {
                    let disks = |i: &Instance| storage.disks(v.assigned.as_deref(), i);
                    // Read at each start, so that roles kept during the pass hold the next one.
                    let restarting = leaving;
                    let held = || restarting || kept.holds_starts();
                    let begin = || if restarting { None } else { kept.begin_start() };
                    let standing = |scope: &Scope| v.holds.standing(&kept.holds(), scope);
                    waiting = reconcile(&mut client, runtime, &v.instances, disks, &mut reported, standing, held, begin, &kept.0.ports, &mut taken, &mut runs, &mut holdback).await?;
                    // Its last instance gone (forgotten) on a node without `compute`: the agent
                    // starts again without its guest paths, after the network pass below.
                    restart = cfg.follow.is_some() && kept.must_restart(runtime);
                    if !restart {
                        leaving = false;
                    }
                }
                // After the instances: their interfaces exist once they run. Before a restart
                // too, so that what is left of the instances gone (their metadata, user data
                // included) leaves the datapath.
                // Not while it is not known whose an interface is: all stays as it is.
                if let (Some(n), Some(taken)) = (&v.networks, &taken) {
                    network.fetch_guests(&mut client, &v.instances).await;
                    let own = |i: &&Instance| !taken.contains(&i.metadata.uid);
                    let instances = if taken.is_empty() {
                        std::borrow::Cow::Borrowed(&v.instances)
                    } else {
                        std::borrow::Cow::Owned(v.instances.iter().filter(own).cloned().collect())
                    };
                    if network.apply(&instances, n).await {
                        locked(&kept.0.ports).retain(|_, up| *up);
                    }
                }
                if restart {
                    if left(network, kept).await {
                        roles_changed = true;
                        return Ok(());
                    }
                    // Tried again at the next pass.
                    (leaving, waiting) = (true, true);
                }
                // The next retry comes a full interval after this pass, however long it took.
                retry.reset();
            }
        };
        // The reader ended (its stream lost, or the session's connection): no other pass begins.
        // With the requests link ended, the pass in flight is dropped at the step it is in;
        // otherwise it ends at its next report that fails, or at its end. Either way the session
        // ends with the reader's result first: a refusal that names the leader is not lost. The
        // worker ended (a report that failed, or a restart for the roles), or the requests link
        // while the reader runs: the session with it.
        let answering = answer_requests(
            runtime,
            &cfg.key,
            &client_for_requests,
            &listed,
            requests.as_mut(),
            &answers,
        );
        tokio::pin!(reader, worker, answering);
        tokio::select! {
            biased;
            r = &mut reader => {
                let rest = tokio::select! {
                    w = &mut worker => w,
                    a = &mut answering => a,
                };
                r.and(rest)
            }
            w = &mut worker => w,
            a = &mut answering => a,
        }
    }
    .await;
    if let Some(f) = &cfg.follow {
        kept.keep_fence(f, synced.state().fence(), true);
    }
    let refused = match &result {
        Err(AgentError::Rpc(s)) => controllers::refusal(s, loopback).and_then(|r| r.address),
        _ => None,
    }
    .or_else(|| refused_beat.get());
    Ended {
        first_set,
        result,
        compare_again,
        refused,
        roles_changed,
    }
}

/// Whether the session may end for a restart that changes the node's guest paths: the tables of
/// its datapath are emptied first ([`net::Network::clear`]; nothing to empty when it gains them),
/// so that no instance's data stays once it stops running them. A failure is logged and the
/// restart waits for a later pass; the node starts nothing meanwhile, and reports the tables
/// unfinished (`status.compute.unfinished`) until they are emptied or no restart waits.
async fn left<N: net::Network>(network: &mut N, kept: &Kept) -> bool {
    let emptied = match network.clear().await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e,
                "the instance network's tables cannot be emptied: the agent keeps its guest paths \
                 and tries again");
            false
        }
    };
    kept.tables_left(emptied);
    emptied
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::hub;

    /// The count of `hub::NODE_SESSIONS` stays true: every place that takes a client of the
    /// session's connection for calls of its own is listed here with the streams it may have open.
    /// A scan for `client.clone()`, so a signal: a clone under another name is not seen.
    #[test]
    fn who_calls_on_the_session_s_connection_is_known() {
        // The worker's own (the session's `client`) is one more: a call at a time.
        const KNOWN: [(&str, &str, usize); 8] = [
            ("import.rs", "tool:self.tool.clone(),client:", 0), // for the next one
            ("import.rs", "letmutclient=self.", 2),             // reads of uploads (`UploadTurns`)
            (
                "session.rs",
                "let_renewal=Aborting(tokio::spawn(keep_certificate_renewed(",
                1,
            ),
            (
                "session.rs",
                "let_inventory=Aborting(tokio::spawn(refresh_inventory(",
                1,
            ),
            ("session.rs", "letmuthb=", 1),
            ("session.rs", "letclient_for_requests=", 1), // `Requests`; the consoles' is below
            ("session.rs", "letmutreader_client=", 1),    // `Sync`
            (
                "requests.rs",
                "sessions.spawn(console_session(",
                hub::NODE_SESSIONS,
            ),
        ];
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let (mut dirs, mut found) = (vec![src.clone()], vec![]);
        while let Some(dir) = dirs.pop() {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                    continue;
                }
                let name = p.strip_prefix(&src).unwrap().to_str().unwrap().to_owned();
                if !name.ends_with(".rs") || name == "testing.rs" {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap();
                let code = text.split("\nmod tests {").next().unwrap();
                let code = code.lines().filter(|l| !l.trim_start().starts_with("//"));
                let code: String = code.flat_map(str::split_whitespace).collect();
                for (at, _) in code.match_indices("client.clone()") {
                    let before = &code[..at];
                    let from = before.rfind(['{', '}', ';']).map_or(0, |i| i + 1);
                    found.push((name.clone(), before[from..].to_owned()));
                }
            }
        }
        found.sort();
        let mut known = KNOWN.map(|(f, b, _)| (f.to_owned(), b.to_owned()));
        known.sort();
        assert_eq!(found, known, "count its streams: `hub::NODE_SESSIONS`");
        let streams: usize = KNOWN.iter().map(|k| k.2).sum();
        assert_eq!(streams + 1, 24, "of 32, with the worker's");
    }

    /// Storage begins no step (#503 PR 2s, and the image part of a pass does not begin, which asks
    /// the same): while the newest view is of the worker's stream and assigns storage it is that
    /// view's, otherwise `None`: a view of another stream, a view without storage, no view, or
    /// the reader ended (its sender dropped), even with a last view of the right stream.
    #[test]
    fn storage_has_no_view_once_the_reader_ended_or_on_another_stream() {
        use std::sync::Arc;
        let view = |stream, assigned: Option<Arc<storage::Assigned>>| {
            Some(Arc::new(View {
                stream,
                instances: Vec::new(),
                holds: Default::default(),
                assigned,
                networks: None,
                member: None,
            }))
        };
        let assigned = Arc::new(storage::Assigned::default());
        let (tx, rx) = tokio::sync::watch::channel(None);
        assert!(storage_view(&rx, 1).is_none(), "no view");
        tx.send_replace(view(1, Some(assigned.clone())));
        let got = storage_view(&rx, 1).unwrap();
        assert!(Arc::ptr_eq(&got, &assigned), "the newest view's storage");
        assert!(storage_view(&rx, 2).is_none(), "a view of another stream");
        tx.send_replace(view(2, None));
        assert!(storage_view(&rx, 2).is_none(), "a view without storage");
        tx.send_replace(view(2, Some(assigned)));
        assert!(storage_view(&rx, 2).is_some());
        drop(tx);
        assert!(storage_view(&rx, 2).is_none(), "the reader ended");
    }
}
