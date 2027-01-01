//! What the agent keeps across its sessions.

use crate::reconcile::Runs;
use crate::{
    Runtime, Sweeper, Synced, backoff, blocking, controllers, holds, host, inventory, qemu, ready,
    roles, sweep,
};
use std::collections::BTreeMap;
use std::time::Duration;
#[cfg(any(test, feature = "test-util"))]
use torngat_proto::v1::HeartbeatRequest;
use uuid::Uuid;

/// A task that ends with what holds it (the session, or the agent's run), however that ends.
#[derive(Debug)]
pub(crate) struct Aborting(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for Aborting {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The least time between two writes of the fence for changes (a comparison writes it at once),
/// and the most a change waits to be written: a node that stops may lose the fence's last second.
pub(crate) const FENCE_EVERY: Duration = Duration::from_secs(1);

/// What the agent keeps across its sessions, shared with each session's refresh. Cloning shares
/// it.
#[derive(Debug, Clone)]
pub struct Kept(pub(crate) std::sync::Arc<KeptState>);

#[derive(Debug)]
pub(crate) struct KeptState {
    /// What the node's disks last said: a disk asleep at reconnect keeps it.
    disks: std::sync::Mutex<Vec<torngat_api::node::Device>>,
    /// What the host status reader remembers (`host::Memory`).
    host: std::sync::Mutex<host::Memory>,
    /// The host status last reported to a controller (`Some(None)`: reported without one);
    /// `None` until the first report.
    pub(crate) reported_host: std::sync::Mutex<Option<Option<torngat_api::node::HostStatus>>>,
    /// Where the host status is read: `/`, or a made-up tree in tests.
    host_root: std::path::PathBuf,
    /// Where the disks are read ([`crate::disks::collect`]): `/`, or a made-up tree in tests.
    pub(crate) disk_root: std::path::PathBuf,
    /// Looks the refresh finished (each: the host status, and the full inventory when due).
    pub(crate) looks: std::sync::atomic::AtomicU64,
    /// The ready marker ([`ready`]), written at the first completed comparison of this run of the
    /// daemon; `None`: none is kept.
    ready: Option<std::path::PathBuf>,
    /// The marker was written in this run: later comparisons do not write it again.
    ready_written: std::sync::atomic::AtomicBool,
    /// What the node holds from the controller. Held by the one session that runs.
    pub(crate) synced: tokio::sync::Mutex<Synced>,
    /// The `Sync` streams this run of the agent opened, counted across its sessions: a view
    /// ([`View::stream`](crate::session::View::stream)) says from which it comes.
    streams: std::sync::atomic::AtomicU64,
    /// What the node keeps of its controllers ([`controllers`]).
    controllers: std::sync::Mutex<Followed>,
    /// What the node keeps of its roles ([`roles`]).
    roles: std::sync::Mutex<KeptRoles>,
    /// The operator's suspensions, as the node was last told them ([`holds`]).
    holds: std::sync::Mutex<holds::Holds>,
    /// Whose ports the switch may hold ([`Ports`]).
    pub(crate) ports: std::sync::Mutex<Ports>,
    /// Its instances that run: one whose process ended is started again and says so, also when it
    /// ended between two sessions. Held by the worker of the one session that runs.
    pub(crate) runs: tokio::sync::Mutex<Runs>,
    /// The forced sweeps of its guests, for a removal of `compute` ([`sweep`]): a task of this
    /// run of the agent, whatever its sessions do.
    pub(crate) sweeps: sweep::Sweeps,
}

/// The instances whose ports the switch may hold, across sessions: each that ran since the last
/// pass of the datapath that was done, and whether it still runs. One that ends leaves its ports'
/// records to that pass: until then no other starts with their names
/// ([`reconcile`](fn@crate::reconcile)).
pub(crate) type Ports = BTreeMap<Uuid, bool>;

/// What the node keeps of its roles across sessions.
#[derive(Debug, Default)]
struct KeptRoles {
    /// The roles' JSON last looked at (taken or not), so that each one is looked at once.
    seen: Option<Vec<u8>>,
    /// The roles on disk, as read when the agent started or written since.
    on_disk: roles::OnDisk,
    /// Why the node runs its guest paths or not, as last found: each change is logged once.
    guests: Option<roles::Guests>,
    /// A controller that sends no roles was warned about.
    none_sent: bool,
    /// The last roles taken that could not be written (a full or read-only disk), until roles
    /// are written or match those on disk.
    unkept: Option<torngat_api::node::NodeRoles>,
    /// What [`Kept::must_restart`] last found besides [`Self::guests`]: how many instances the
    /// node keeps state of (`None`: it cannot tell), and whether the agent runs its guest paths.
    found: Option<(Option<usize>, bool)>,
    /// The instance network's tables could not be emptied for a restart that drops the guest
    /// paths ([`left`](crate::session::left)); cleared once no such restart waits.
    tables: bool,
}

impl KeptRoles {
    /// The node starts no instance ([`Kept::holds_starts`]), from why it runs its guest paths as
    /// last found: only its instances keep them and it was told roles (kept on disk, a file there
    /// it cannot use, or roles without `compute` it could not write); `compute` on disk keeps
    /// them but it was told roles without it that it could not write. Roles that could not be
    /// written never decide the guest paths: the agent started again would no longer have them,
    /// and would be started again, and again.
    fn holds(&self) -> bool {
        let unkept_without = self.unkept.as_ref().is_some_and(|r| !r.compute());
        match self.guests {
            Some(roles::Guests::Held(_)) => self.on_disk != roles::OnDisk::Absent || unkept_without,
            // Roles kept since without `compute` hold the starts at once, before the worker
            // decides the guest paths again ([`Kept::must_restart`]).
            Some(roles::Guests::Compute) => {
                unkept_without
                    || (self.on_disk != roles::OnDisk::Absent
                        && !self
                            .on_disk
                            .roles()
                            .is_some_and(torngat_api::node::NodeRoles::compute))
            }
            Some(roles::Guests::Off) | None => false,
        }
    }
}

/// What the node keeps of its controllers across sessions.
#[derive(Debug, Default)]
struct Followed {
    /// Its list, checked, with each entry's mark (a voter that serves streams, #144 7d).
    list: Vec<controllers::Listed>,
    /// The list's JSON last looked at (taken or not), so that each one is looked at once.
    seen: Option<Vec<u8>>,
    /// The controller of its last complete comparison: always the leader's session's, never a
    /// voter that served the stream.
    last: Option<String>,
    /// The fence last written, and when.
    fence: Option<(controllers::Fence, std::time::Instant)>,
    /// When it last opened a session or a stream at once, whatever the reason (Q152 a, Q173 a).
    quick: controllers::QuickWait,
    /// The voters that gave it no stream lately.
    held: controllers::HoldBack,
    /// When a voter that gave it no stream was last said.
    said_no_stream: Option<std::time::Instant>,
    /// The leader told it, in a comparison or change of a stream from the leader since the agent
    /// started (the daemon started, or the agent ran again for a change of its guest paths), to
    /// join the store as a member ([`controllers::told_to_join`]).
    told: bool,
}

impl Default for Kept {
    fn default() -> Self {
        Self::new("/".into(), None)
    }
}

impl Kept {
    /// Reads the host status under `root` instead of `/` (tests).
    pub fn with_host_root(host_root: std::path::PathBuf) -> Self {
        Self::new(host_root, None)
    }

    /// Like [`Kept::with_host_root`], keeping the ready marker at `ready` (tests).
    pub fn with_ready_file(host_root: std::path::PathBuf, ready: std::path::PathBuf) -> Self {
        Self::new(host_root, Some(ready))
    }

    /// Like [`Kept::default`], sweeping a node's guests with `sweeper` instead of systemd
    /// ([`sweep`]; tests).
    pub fn with_sweeper(sweeper: std::sync::Arc<dyn Sweeper>) -> Self {
        Self::with("/".into(), "/".into(), None, sweeper)
    }

    /// Like [`Kept::with_host_root`], sweeping a node's guests with `sweeper` (tests).
    pub fn with_host_root_and_sweeper(
        host_root: std::path::PathBuf,
        sweeper: std::sync::Arc<dyn Sweeper>,
    ) -> Self {
        Self::with(host_root, "/".into(), None, sweeper)
    }

    /// Like [`Kept::default`], reading the disks under `disk_root` instead of `/` (tests).
    pub fn with_disk_root(disk_root: std::path::PathBuf) -> Self {
        Self::with(
            "/".into(),
            disk_root,
            None,
            std::sync::Arc::new(qemu::SystemdSweep::default()),
        )
    }

    pub(crate) fn new(host_root: std::path::PathBuf, ready: Option<std::path::PathBuf>) -> Self {
        Self::with(
            host_root,
            "/".into(),
            ready,
            std::sync::Arc::new(qemu::SystemdSweep::default()),
        )
    }

    fn with(
        host_root: std::path::PathBuf,
        disk_root: std::path::PathBuf,
        ready: Option<std::path::PathBuf>,
        sweeper: std::sync::Arc<dyn Sweeper>,
    ) -> Self {
        Self(std::sync::Arc::new(KeptState {
            disks: Default::default(),
            host: Default::default(),
            reported_host: Default::default(),
            host_root,
            disk_root,
            looks: Default::default(),
            ready,
            ready_written: Default::default(),
            synced: Default::default(),
            streams: Default::default(),
            controllers: Default::default(),
            roles: Default::default(),
            holds: Default::default(),
            ports: Default::default(),
            runs: Default::default(),
            sweeps: sweep::Sweeps::new(sweeper),
        }))
    }

    /// The number of a stream just opened: new in this run of the agent.
    pub(crate) fn stream_opened(&self) -> u64 {
        self.0
            .streams
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1
    }

    /// The operator's suspensions, as the node was last told them.
    pub(crate) fn holds(&self) -> std::sync::MutexGuard<'_, holds::Holds> {
        self.0
            .holds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn roles(&self) -> std::sync::MutexGuard<'_, KeptRoles> {
        self.0
            .roles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Takes the roles `json` the controller sent after a complete comparison (each value sent
    /// looked at once), if they pass their checks: written to the node's data directory
    /// ([`blocking`]) when they differ from those kept there. Roles that fail their checks are
    /// logged once and change nothing; roles that cannot be written are logged, tried again with
    /// the next message, and meanwhile kept aside: without `compute` they hold the node's starts
    /// ([`KeptRoles::holds`]), and they never decide its guest paths. `None` (none sent) keeps the
    /// roles it has; with
    /// none kept either, the controller is of an earlier release (warned once). Roles kept that
    /// carry a removal of `compute` forced, after roles that did not, begin a sweep of the
    /// node's guests ([`sweep`]), which runs beside the session: this never waits for it.
    pub(crate) fn take_roles(&self, follow: &controllers::Follow, json: Option<&[u8]>) {
        // Only roles on disk that changed are followed (at the handler's rate otherwise).
        if self.take(follow, json) {
            self.roles_kept();
        }
    }

    /// [`Self::take_roles`], but for what follows the roles kept: whether new roles were written.
    fn take(&self, follow: &controllers::Follow, json: Option<&[u8]>) -> bool {
        let mut kept = self.roles();
        let Some(json) = json else {
            if kept.on_disk.roles().is_none() && !kept.none_sent {
                kept.none_sent = true;
                tracing::warn!(
                    "this controller sends no roles: update the controllers (the node keeps no \
                     role, so it runs no guest path unless it still has instances)"
                );
            }
            return false;
        };
        if kept.seen.as_deref() == Some(json) {
            return false;
        }
        let mut written = false;
        match roles::take(json) {
            Ok(taken) if kept.on_disk.roles() != Some(&taken) => {
                if let Err(e) = blocking(|| roles::write(&follow.dir, &taken)) {
                    tracing::error!(error = %e, "the node's roles sent cannot be kept: tried again");
                    kept.unkept = Some(taken);
                    return false;
                }
                tracing::info!(roles = ?taken.roles, "the node's roles are kept");
                kept.on_disk = roles::OnDisk::Roles(taken);
                kept.unkept = None;
                written = true;
            }
            Ok(_) => kept.unkept = None,
            Err(e) => tracing::error!(error = %e, "the node's roles sent are not taken"),
        }
        kept.seen = Some(json.to_vec());
        written
    }

    /// Whether the agent must start again: whether the node is to run its guest paths, by the
    /// roles it keeps and the instances `runtime` keeps state of ([`roles::guests`]), is not
    /// whether it does (`runtime`). Decided from that state each time, so a restart is asked
    /// for until it happens. A change of why it runs them is logged once.
    pub(crate) fn must_restart<R: Runtime>(&self, runtime: &R) -> bool {
        let instances = blocking(|| runtime.instances_kept());
        let mut kept = self.roles();
        let now = roles::guests(kept.on_disk.roles(), &instances);
        let changed = kept.guests.replace(now) != Some(now);
        if changed {
            match (now, &instances) {
                (roles::Guests::Held(Some(n)), _) => tracing::warn!(
                    instances = n,
                    "compute removed but {n} instances remain: kept until they are removed"
                ),
                (roles::Guests::Held(None), Err(e)) => tracing::error!(error = %e,
                    "cannot tell whether the node has instances: its guest paths are kept"),
                _ => {}
            }
        }
        let restart = now.run() != runtime.guests();
        let found = Some((instances.as_ref().ok().copied(), runtime.guests()));
        // No restart waits: no table waits to be emptied for one.
        let tables = kept.tables && restart;
        if changed || kept.found != found || kept.tables != tables {
            (kept.found, kept.tables) = (found, tables);
            self.0.sweeps.note_changed();
        }
        // Once per change: asked again at each pass while the restart waits (`left`).
        if restart && changed {
            tracing::warn!(
                guests = now.run(),
                "whether the node runs its guest paths changed: the agent starts again \
                 (instances are not stopped)"
            );
        }
        restart
    }

    /// Reads the roles kept in `dir`, as the agent starts: roles that carry a removal of
    /// `compute` forced begin a sweep of the node's guests before anything is reported of it.
    pub(crate) fn load_roles(&self, dir: &std::path::Path) {
        self.roles().on_disk = roles::load(dir);
        self.roles_kept();
    }

    /// What follows the roles kept: the sweeps follow the removal of `compute` they carry forced
    /// ([`sweep`]), and the node's compute report is sent again if it changed.
    fn roles_kept(&self) {
        let forced = self
            .roles()
            .on_disk
            .roles()
            .and_then(torngat_api::node::NodeRoles::compute_forced);
        self.0.sweeps.note(forced);
        self.0.sweeps.note_changed();
    }

    /// What the node reports of its compute side (`status.compute`): `None` until
    /// [`Self::must_restart`] first decided whether it runs its guest paths (and on an agent that
    /// keeps no roles). Its state, the removal of `compute` and its sweeps ([`sweep`]) from one
    /// read of the roles kept on disk (`active` with them holding `compute`, else `held` while
    /// the agent runs its guest paths or instances remain as last found, else `off`), so that the
    /// report is whole between new roles and the next decision; and what is unfinished, the
    /// first of: a sweep that left processes in the VM slice (`units`), instances it cannot count
    /// (`state`), tables it cannot empty (`tables`). While `active`, the error `no_acceleration`
    /// when the host under its root has no hardware acceleration ([`inventory::accelerated`], #167
    /// PR 6): the controller then places nothing new on the node. Checked as the controller checks
    /// it: one that fails is logged and not sent (the controller would drop it).
    pub(crate) fn compute_report(&self) -> Option<torngat_api::node::ComputeReport> {
        use torngat_api::node::{self as n, ComputeState};
        let (state, instances, removal, forced, tables) = {
            let kept = self.roles();
            let (instances, runs) = kept.found?;
            // The state and the removal from the same roles: those on disk now, which may be
            // newer than the last decision on the guest paths (made at the next pass).
            let on_disk = kept.on_disk.roles();
            let state = if on_disk.is_some_and(n::NodeRoles::compute) {
                ComputeState::Active
            } else if runs || instances != Some(0) {
                ComputeState::Held
            } else {
                ComputeState::Off
            };
            let removal = on_disk
                .and_then(n::NodeRoles::compute_removal)
                .map(|r| r.number);
            let forced = on_disk.and_then(n::NodeRoles::compute_forced);
            (state, instances, removal, forced, kept.tables)
        };
        let (swept, units) = self.0.sweeps.report(forced);
        let unfinished = if units {
            Some(n::COMPUTE_UNFINISHED_UNITS)
        } else if instances.is_none() {
            Some(n::COMPUTE_UNFINISHED_STATE)
        } else if tables {
            Some(n::COMPUTE_UNFINISHED_TABLES)
        } else {
            None
        };
        let error = (state == ComputeState::Active && !inventory::accelerated(&self.0.host_root))
            .then(|| n::COMPUTE_ERROR_NO_ACCELERATION.to_owned());
        let report = n::ComputeReport {
            state,
            instances: instances.and_then(|i| u64::try_from(i).ok()),
            removal,
            swept,
            unfinished: unfinished.map(str::to_owned),
            error,
        };
        match report.validate() {
            Ok(()) => Some(report),
            Err(e) => {
                tracing::error!(error = %e, ?report, "the compute report is not sent");
                None
            }
        }
    }

    /// Notes whether the instance network's tables could be emptied for a restart
    /// ([`left`](crate::session::left)).
    pub(crate) fn tables_left(&self, emptied: bool) {
        let mut kept = self.roles();
        if kept.tables == emptied {
            kept.tables = !emptied;
            drop(kept);
            self.0.sweeps.note_changed();
        }
    }

    /// The node starts no instance ([`KeptRoles::holds`]): chiefly while its guest paths run only
    /// because instances remain (or it cannot tell whether any does: `Held(None)`) and it keeps
    /// roles without `compute` (it is being removed) or a roles file it cannot use, as last found
    /// by [`Self::must_restart`]. The session calls that before its first reconcile, at its first
    /// complete comparison, so this is never read before it. A node with no roles file at all
    /// (never told them, under controllers that send none) is not held for its instances: it
    /// starts them again after a restart.
    pub(crate) fn holds_starts(&self) -> bool {
        self.roles().holds()
    }

    /// A start of an instance may begin: `None` while the node holds its starts
    /// ([`KeptRoles::holds`]). Otherwise the start is counted in flight ([`sweep::Starts`]) before
    /// the roles' lock is let go, so that roles kept after this check, and the sweep they begin
    /// once kept, see it (owner's decision Q462 a).
    pub(crate) fn begin_start(&self) -> Option<sweep::Begun<'_>> {
        let kept = self.roles();
        (!kept.holds()).then(|| self.0.sweeps.starts().begin())
    }

    fn followed(&self) -> std::sync::MutexGuard<'_, Followed> {
        self.0
            .controllers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The list of controllers it keeps.
    pub(crate) fn list(&self) -> Vec<std::net::SocketAddr> {
        controllers::addresses(&self.followed().list)
    }

    pub(crate) fn set_list(&self, list: Vec<controllers::Listed>) {
        self.followed().list = list;
    }

    /// Whether a session or a stream opens at once, after one that `asked` for it: at most once
    /// per [`controllers::QUICK_SPACING`] for every reason together.
    pub(crate) fn quick_at_once(&self, asked: bool, now: std::time::Instant) -> bool {
        self.followed().quick.at_once(asked, now)
    }

    /// The voter whose stream the node of `follow` takes in the session with the controller at
    /// `session`, the socket address the session's connection reached (a host name resolved: S1
    /// of the pre-PR review), so that the session's own controller, the leader, is never chosen
    /// ([`controllers::voter_of`]); `None`: the session's, also when that address is not known.
    pub(crate) fn choose(
        &self,
        follow: &controllers::Follow,
        session: Option<std::net::SocketAddr>,
    ) -> Option<std::net::SocketAddr> {
        let session = session?;
        let now = std::time::Instant::now();
        let f = self.followed();
        controllers::voter_of(follow, f.told, &f.list, session, |a| f.held.held(a, now))
    }

    /// Takes the member instruction of a stream from the leader (`json`): one that tells the node
    /// to join sets [`Followed::told`] for good; none, or another, leaves it as it is.
    pub(crate) fn told(&self, json: Option<&[u8]>) {
        if controllers::told_to_join(json) {
            self.followed().told = true;
        }
    }

    /// What follows the end of the stream of the voter at `addr` ([`controllers::after_voter`]);
    /// held back when its stream is taken from the leader, and said at most once a minute (`why`:
    /// a marker or a status code, the node's own reason, never a message from the wire).
    pub(crate) fn after_voter(
        &self,
        addr: std::net::SocketAddr,
        compare_again: bool,
        why: &str,
    ) -> controllers::AfterVoter {
        let now = std::time::Instant::now();
        let mut f = self.followed();
        let next = controllers::after_voter(compare_again, &mut f.quick, now);
        match next {
            controllers::AfterVoter::Again => tracing::info!(controller = %addr,
                "the voter that serves this node's stream asked for a new comparison: a new \
                 stream there"),
            controllers::AfterVoter::Leader => {
                f.held.hold(addr, now, backoff::spread_seed());
                if controllers::spaced(&mut f.said_no_stream, now, controllers::SAY_EVERY) {
                    tracing::warn!(controller = %addr, why,
                        "the voter chosen gives this node no stream: it is taken from the leader, \
                         and that voter is not chosen again for a minute or more");
                }
            }
        }
        next
    }

    /// The controller of its last complete comparison.
    pub(crate) fn last(&self) -> Option<String> {
        self.followed().last.clone()
    }

    pub(crate) fn set_last(&self, addr: &str) {
        self.followed().last = Some(addr.to_owned());
    }

    /// Takes the list `json` the controller sent (once per list sent), if it passes its checks:
    /// written to the node's data directory ([`blocking`]), then used. One that
    /// fails its checks is logged once and changes nothing; one that cannot be written is logged
    /// and tried again with the next message. `None` (none sent) keeps the list it has.
    pub(crate) fn take_list(&self, follow: &controllers::Follow, json: Option<&[u8]>) {
        let Some(json) = json else { return };
        if self.followed().seen.as_deref() == Some(json) {
            return;
        }
        let list = match controllers::take_marked_but(json, follow.loopback, follow.but()) {
            Ok(list) => list,
            Err(e) => {
                self.followed().seen = Some(json.to_vec());
                tracing::error!(error = %e, "the list of controllers sent is not taken");
                return;
            }
        };
        match blocking(|| controllers::write_list(&follow.dir, json)) {
            Ok(()) => {
                tracing::info!(controllers = ?list, "the list of controllers is taken");
                let mut followed = self.followed();
                followed.seen = Some(json.to_vec());
                followed.list = list;
            }
            Err(e) => {
                tracing::error!(error = %e, "the list of controllers sent cannot be kept: tried again")
            }
        }
    }

    /// Writes `fence` (what the node applied from its stream) when it changed since the last
    /// write, at once when `now`, otherwise at most once a second. A write that fails is logged
    /// and tried again at the next change.
    pub(crate) fn keep_fence(
        &self,
        follow: &controllers::Follow,
        fence: Option<&controllers::Fence>,
        now: bool,
    ) {
        let Some(fence) = fence else { return };
        let due = match &self.followed().fence {
            Some((written, _)) if written == fence => false,
            Some((_, at)) => now || at.elapsed() >= FENCE_EVERY,
            None => true,
        };
        if !due {
            return;
        }
        match blocking(|| controllers::write_fence(&follow.dir, fence)) {
            Ok(()) => self.followed().fence = Some((fence.clone(), std::time::Instant::now())),
            Err(e) => tracing::error!(error = %e, "the sync fence cannot be kept"),
        }
    }

    /// Removes the ready marker: the daemon has not completed a comparison yet. A failure is logged;
    /// the marker is written at the first completed comparison.
    pub fn clear_ready(&self) {
        self.0
            .ready_written
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if let Some(p) = &self.0.ready
            && let Err(e) = ready::clear(p)
        {
            tracing::error!(error = %e, path = %p.display(), "cannot remove the ready marker");
        }
    }

    /// Writes the ready marker, once per run of the daemon: called when a stream's comparison
    /// completes (its `Compared` is accepted); the node holds what the controller wants of it. A
    /// call after the marker was written does nothing. A failure is logged and does not stop the
    /// daemon (the node keeps its work); it is tried again at the next session's first comparison.
    /// Without the marker a boot on trial falls back after the boot check's time.
    pub(crate) fn mark_ready(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        if let Some(p) = &self.0.ready
            && !self.0.ready_written.load(SeqCst)
        {
            match ready::mark(p) {
                Ok(()) => self.0.ready_written.store(true, SeqCst),
                Err(e) => {
                    tracing::error!(error = %e, path = %p.display(), "cannot write the ready marker")
                }
            }
        }
    }

    /// What the node's heartbeats say of its stream, read when called (tests: how far the node
    /// applied the controller's messages). `None` while a session holds what the node keeps of
    /// the stream: taken before the agent runs, it follows every session.
    #[cfg(any(test, feature = "test-util"))]
    pub fn heartbeats(
        &self,
    ) -> Option<impl Fn() -> HeartbeatRequest + Send + Sync + 'static + use<>> {
        self.0.synced.try_lock().ok().map(|s| s.heartbeats())
    }

    /// The revision of the object of a kind and id the node holds from its stream, read when
    /// called (tests). `None` while a session holds the stream, as [`Kept::heartbeats`].
    #[cfg(any(test, feature = "test-util"))]
    pub fn held_revisions(
        &self,
    ) -> Option<impl Fn(torngat_proto::v1::Kind, &str) -> Option<u64> + Send + Sync + 'static + use<>>
    {
        self.0.synced.try_lock().ok().map(|s| s.held_revisions())
    }

    /// How many looks the refresh finished (tests and diagnostics).
    pub fn looks(&self) -> u64 {
        self.0.looks.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn disks(&self) -> Vec<torngat_api::node::Device> {
        self.0.disks.lock().map(|d| d.clone()).unwrap_or_default()
    }

    pub(crate) async fn host(&self) -> Option<torngat_api::node::HostStatus> {
        host::collect(&self.0.host_root, &self.0.host).await
    }

    /// What the controller now has, after a successful `Register`.
    pub(crate) fn reported(&self, status: &torngat_api::node::NodeStatus) {
        if let Ok(mut d) = self.0.disks.lock() {
            d.clone_from(&status.inventory.devices);
        }
        if let Ok(mut h) = self.0.reported_host.lock() {
            *h = Some(status.host.clone());
        }
    }
}

#[cfg(test)]
mod tests;
