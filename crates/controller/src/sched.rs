//! The scheduling code's context and its round (#144 S2-4b; docs/ARCHITECTURE.md, "The
//! controller's three programs"): the passes over resources and the scheduler reach the store only
//! through the scheduling caller's handle ([`torngat_seam::Seam::scheduling`]), whose every call is
//! checked against the scheduling program's lists, and hold no store, no key, no CA and no link
//! (`the_scheduling_side_calls_no_store_but_through_the_seam`,
//! `the_scheduling_side_names_no_key_no_ca_and_no_link`, `crates/torngatd/tests/store_sides.rs`).
//! Run by the scheduling program (`torngatd schedule`, #144 S2-8c), on the scheduling socket, with
//! the liveness stream as its source ([`crate::Streamed`]).
//!
//! The passes that stay with the keys (the member removals, token expiry, destroyed volume keys,
//! the keys a controller member needs made `ready`, the cluster level, certificate warnings) are
//! the controller's own loop's ([`crate::housekeeping`]), on its own store.

use std::sync::Arc;
use std::time::{Duration, Instant};

use torngat_seam::{Run, Seam};
use torngat_store::{Key, LeadToken, StoreError};

use crate::scheduler::{Placing, Views};
use crate::{
    Heard, Unanswered, deletes, disks, images, interfaces, led_since, listening_since, membership,
    ops, reachability, removals, storage,
};

/// All the scheduling code may hold (#144 S2-4b, spec-144-s2-4 4.2): the scheduling caller's
/// handle, the liveness it reads, its run, its placements in flight, its view and its hold. No
/// store, no key, no CA, no link. Clones share everything.
#[derive(Debug, Clone)]
pub struct Sched {
    /// `Seam::scheduling`, with the controller program's answer to its one question.
    pub(crate) seam: Seam,
    /// When each node was last heard, and since when that is known without a break (#144 S2-4c,
    /// [`Heard`]): in the scheduling program the liveness stream ([`crate::Streamed`]); in one
    /// process (the crates' tests) [`crate::Serving::live`], sharing its table.
    pub(crate) live: Arc<dyn Heard>,
    /// This scheduler's run: every barrier and placement carries it, with its view's number
    /// (the fence, owner's decision Q402 a). Made once, here, for the controller value: its loops
    /// started again keep it, and its view numbers keep growing ([`Views`] is shared by clones).
    pub(crate) run: Run,
    /// The scheduler's placements in flight ([`Placing`]).
    pub(crate) placing: Placing,
    /// The scheduler's view, the `World` the round hands it, its state ([`Views`]).
    pub(crate) views: Views,
    /// The hold after a new lead ([`crate::PLACEMENT_HOLD`]); none: the scheduler places at once.
    pub(crate) placement_hold: Option<Duration>,
}

impl Sched {
    /// The context of the scheduling code on `seam` (a scheduling caller's handle, of either
    /// form), reading `live`: a new run, no placement in flight, no view, no hold.
    pub(crate) fn new(seam: Seam, live: Arc<dyn Heard>) -> Self {
        Self {
            seam,
            live,
            run: Run::new(),
            placing: Placing::default(),
            views: Views::default(),
            placement_hold: None,
        }
    }

    /// After each new lead, places nothing until every `active` node that takes instances was
    /// heard in that lead, or for `hold` at most ([`crate::PLACEMENT_HOLD`]; #157 PR B2, owner's
    /// decisions Q299 b, Q359 a). Off unless set.
    pub fn with_placement_hold(mut self, hold: Duration) -> Self {
        self.placement_hold = Some(hold);
        self
    }

    /// The scheduling program's context (#144 S2-8c): on `seam`, reading the liveness stream whose
    /// server `heard` names, started here; the stream's client sends the state this scheduler says.
    /// The client too, whose end is the program's.
    pub fn streamed(
        seam: Seam,
        heard: torngat_seam::heard::Config,
    ) -> (Self, torngat_seam::heard::Listener) {
        let told = torngat_seam::SchedulerStatusHandle::default();
        let listener = torngat_seam::heard::Listener::start(heard, told.clone());
        let mut sched = Self::new(seam, Arc::new(crate::Streamed(listener.clone())));
        sched.views = Views::telling(told);
        (sched, listener)
    }

    /// The scheduler's state as the API shows it (`status.scheduler`, #157 PR B2): told by the
    /// scheduler while its controller leads, empty otherwise.
    pub fn status(&self) -> torngat_seam::SchedulerStatusHandle {
        self.views.shown()
    }

    /// Runs the scheduling code's two loops forever (#144 S2-4b; the scheduling program's
    /// since S2-8c): the scheduling round ([`tick`]), one every `every`, and the
    /// scheduler's own loop ([`crate::scheduler::run`]). They end when this future is dropped; a
    /// panic of the scheduler's loop ends it too, as a panic of a round does.
    pub async fn run(self, every: Duration) {
        let mut placer = crate::Loop::spawn(crate::scheduler::run(self.clone(), every));
        let rounds = async {
            let mut rounds = Rounds::default();
            loop {
                tick(&self, &mut rounds, &Instant::now).await;
                tokio::time::sleep(every).await;
            }
        };
        tokio::select! {
            () = placer.ended() => {}
            () = rounds => {}
        }
    }
}

/// What the scheduling round keeps from one tick to the next.
#[derive(Debug, Default)]
pub(crate) struct Rounds {
    /// When the reachability pass last ran.
    reachability: Option<Instant>,
    /// When old operations were last removed, and where the next pass goes on ([`ops`]).
    operations: (Option<Instant>, Option<Key>),
    /// Since when the confirmations have failed for want of an answer, if the last one did:
    /// logged at the first, then once a minute until one succeeds, not at every tick (#205 C3b).
    unanswered: Option<Unanswered>,
    /// Since when this controller leads, by its lead: the reachability pass calls no node offline
    /// before it has led for `REACHABILITY_OFFLINE_AFTER` (its table starts empty).
    led: Option<(LeadToken, Instant)>,
}

/// One tick of the scheduling round: the confirmation, then the lead taken, then a round if both
/// succeeded (#144 S2-4b: the lead token in place of Raft's term, which the handle does not give;
/// on one replica it changes exactly when the term it leads in does). `clock` is this process's
/// clock (a test's: a controlled one), for the lead and the reachability pass.
pub(crate) async fn tick(s: &Sched, rounds: &mut Rounds, clock: &(dyn Fn() -> Instant + Sync)) {
    let confirmed = match s.seam.confirm_leader().await {
        // The lead after the confirmation: one that moved during it is a new lead.
        Ok(()) => s.seam.lead_token().await,
        Err(e) => Err(e),
    };
    rounds.led = led_since(rounds.led, confirmed.as_ref().copied(), clock());
    match confirmed {
        Ok(lead) => {
            if rounds.unanswered.take().is_some() {
                tracing::info!("confirmed as the leader again: scheduler rounds resume");
            }
            // The lead as of this round's start (its confirmation), for the whole round.
            let since = rounds.led.map_or_else(clock, |(_, since)| since);
            round(s, rounds, since, lead, clock).await;
        }
        // Another controller leads, or none does yet; or this one is stopping.
        Err(StoreError::NotLeader { .. } | StoreError::Closed) => {}
        Err(e) => {
            if let Some(for_) = Unanswered::due(&mut rounds.unanswered, clock()) {
                tracing::warn!(error = %e, for_s = for_.as_secs(),
                    "not confirmed as the leader: no scheduler round until it is");
            }
        }
    }
}

/// One round of the scheduling code, started by the confirmed leader in `lead`: the deletes, the
/// removal of `compute`, the disks (whose `World` it hands the scheduler's next pass), storage,
/// interfaces, images, reachability each [`reachability::EVERY`], and the removal of old operations
/// each [`ops::REMOVE_EVERY`]. It stops before its next
/// pass once the replica no longer takes itself for the leader.
async fn round(
    s: &Sched,
    rounds: &mut Rounds,
    led_since: Instant,
    lead: LeadToken,
    clock: &(dyn Fn() -> Instant + Sync),
) {
    let view = s.seam.view();
    let leads = || view.believes_leader();
    // First, so that this round's disks and interface passes release what it held.
    if let Err(e) = deletes::finish_deletes_once(s).await {
        tracing::warn!(error = %e, "instance delete pass failed");
    }
    if !leads() {
        return;
    }
    // Before the disks pass: what it takes off a node is placed by the scheduler's next pass
    // with this round's `World`.
    let now = time::OffsetDateTime::now_utc();
    match removals::compute_once(&s.seam, now).await {
        Ok(_) | Err(membership::ReconcileError::NotLeader) => {}
        Err(e) => tracing::warn!(error = %e, "compute removal pass failed"),
    }
    if !leads() {
        return;
    }
    let world = match disks::disks_once(s).await {
        Ok((w, 0)) => w,
        // What it changed (such as a boot disk it made) is read again.
        Ok(_) => disks::World::read(&s.seam).await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "cannot read instances and volumes");
            None
        }),
        Err(e) => {
            tracing::warn!(error = %e, "disks pass failed");
            None
        }
    };
    // Moved to the scheduler's loop, one decider for every instance (spec #157 B, 4.6, owner's
    // decision Q342 a): its next pass takes it, if it is of its own lead.
    if let Some(world) = world {
        s.views.hand_world(lead, world);
    }
    if !leads() {
        return;
    }
    if let Err(e) = storage::storage_once(s).await {
        tracing::warn!(error = %e, "storage pass failed");
    }
    if !leads() {
        return;
    }
    if let Err(e) = interfaces::interfaces_once(s).await {
        tracing::warn!(error = %e, "interface pass failed");
    }
    if !leads() {
        return;
    }
    if let Err(e) = images::images_once(s).await {
        tracing::warn!(error = %e, "image pass failed");
    }
    // Operations are completed by the scheduler's loop, from its view (#157 PR B2).
    if !leads() {
        return;
    }
    let at = clock();
    // Counted from when it both leads and hears without a break (#144 S2-4c): a liveness source
    // that cannot tell runs no pass, and is asked again at the next round.
    if let Some(listening) = listening_since(Some(led_since), s.live.since())
        && rounds
            .reachability
            .is_none_or(|t| at.saturating_duration_since(t) >= reachability::EVERY)
    {
        let now = (at, time::OffsetDateTime::now_utc());
        rounds.reachability = Some(at);
        if let Err(e) = reachability::reachability_once(s, listening, now).await {
            tracing::warn!(error = %e, "reachability pass failed");
        }
    }
    if !leads() {
        return;
    }
    // The first so long after the lead began: a clock that is wrong when a machine starts has been set
    // by then.
    let (last, after) = &mut rounds.operations;
    let since = last.map_or(led_since, |t| t.max(led_since));
    if at.saturating_duration_since(since) >= ops::REMOVE_EVERY {
        *last = Some(at);
        let now = time::OffsetDateTime::now_utc();
        if let Err(e) = ops::remove_old_once(&s.seam, after, now).await {
            tracing::warn!(error = %e, "removal of old operations failed");
        }
    }
}
