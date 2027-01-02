//! Workload runtimes: QEMU ([`crate::qemu`]) and a fake one for tests.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use torngat_api::compute::{Instance, Runtime as RuntimeKind};
use uuid::Uuid;

use crate::hub::{AttachError, ConsoleIo};
use crate::storage::Attachment;

/// A disk for an instance: one of its volumes, open on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub volume: Uuid,
    /// The decrypted device.
    pub attachment: Attachment,
    /// The instance boots from it.
    pub boot: bool,
    /// Its size in bytes, as the node last saw it.
    pub size: u64,
    /// Its limits (IOPS, bytes per second), from its volume type.
    pub throttle: torngat_api::storage::Throttle,
}

/// Runs instances on this node. Instances are identified by `metadata.uid`.
pub trait Runtime: Send + Sync + 'static {
    /// Which hypervisor this runtime uses (reported to the controller).
    fn kind(&self) -> Option<RuntimeKind>;
    /// It runs guests: the agent reconciles instances with it and runs the instance network. Only
    /// the runtime of a node that does not run its guest paths (`None`, below) says no.
    fn guests(&self) -> bool {
        true
    }
    /// How many instances it keeps state of on this node (started once and not forgotten since
    /// ([`Self::forget`]), running or not): what is still there after the node restarts. An
    /// error when it cannot tell.
    fn instances_kept(&self) -> std::io::Result<usize> {
        Ok(0)
    }
    /// Whether it keeps state of the instance `uid`: it was started on this node and not forgotten
    /// since. `true` when it cannot tell.
    fn keeps_state(&self, uid: Uuid) -> bool;
    /// Starts the instance with `disks` (its volumes, in order) if it is not running. Idempotent.
    fn start(
        &self,
        inst: &Instance,
        disks: &[Disk],
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Gives a running instance any of `disks` it does not have yet, and the new size of those
    /// that grew. Idempotent.
    fn attach(&self, uid: Uuid, disks: &[Disk]) -> impl Future<Output = Result<(), String>> + Send;
    /// Stops the instance if it is running. Idempotent.
    fn stop(&self, uid: Uuid) -> impl Future<Output = Result<(), String>> + Send;
    /// Uids of instances currently running.
    fn running(&self) -> impl Future<Output = Vec<Uuid>> + Send;
    /// Removes what the runtime keeps of instances (console log, UEFI variables) that are not in
    /// `keep`. Only called with every instance that is assigned or may still run in `keep`.
    fn forget(&self, keep: &std::collections::BTreeSet<Uuid>) -> impl Future<Output = ()> + Send {
        let _ = keep;
        async {}
    }
    /// The last [`running`](Self::running) could not tell about some instance: ask again soon.
    fn unsettled(&self) -> bool {
        false
    }
    /// For how long what runs cannot be listed at all, `None` if the last
    /// [`running`](Self::running) could: until it can again, one that is not in that list may run.
    fn unlisted_for(&self) -> Option<Duration> {
        None
    }
    /// The last `max` bytes (at most) of the instance's console log; empty if it has none.
    fn console_output(
        &self,
        uid: Uuid,
        max: u64,
    ) -> impl Future<Output = Result<Vec<u8>, String>> + Send;
    /// A connection to the instance's interactive console. The runtime may take only one at a
    /// time: [`crate::hub::Hubs`] shares it.
    fn console(
        &self,
        uid: Uuid,
    ) -> impl Future<Output = Result<Box<dyn ConsoleIo>, AttachError>> + Send;
}

/// In-memory runtime for tests: the running instances and the disks each started with, the
/// instances whose state it keeps (every one started, until [`Runtime::forget`] drops it), and how
/// many times each was started and a stop of it was tried (failed ones count). Instances named `fail-*` fail to start, and those named
/// `nostop-*` fail to stop (they run on), and `ends-*` end as soon as they started. A test may hold its starts and stops ([`Self::hold_starts`],
/// [`Self::hold_stops`]) and count the agent's passes over its instances ([`Self::looks`],
/// [`Self::look_of_start`]).
#[derive(Debug, Clone, Default)]
pub struct FakeRuntime(
    Arc<Mutex<BTreeMap<Uuid, Vec<Disk>>>>,
    Arc<Mutex<std::collections::BTreeSet<Uuid>>>,
    Arc<Mutex<BTreeMap<Uuid, u32>>>,
    Arc<Mutex<std::collections::BTreeSet<Uuid>>>,
    Arc<Mutex<BTreeMap<Uuid, u32>>>,
    Arc<FakeHolds>,
);

/// What a test holds of a [`FakeRuntime`], and what it counts.
#[derive(Debug, Default)]
pub struct FakeHolds {
    /// While set, a start, or a stop, waits for a permit (taken for good) before it does anything
    /// but count.
    starts: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    stops: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    /// Starts and stops that wait for a permit now.
    holding: std::sync::atomic::AtomicUsize,
    /// While set, what runs cannot be listed, as when systemd does not answer: nothing is started
    /// or stopped then.
    unlisted: std::sync::atomic::AtomicBool,
    /// While set too, that has lasted [`UNLISTED_LONG`].
    long: std::sync::atomic::AtomicBool,
    /// The last [`Runtime::running`] failed so.
    blind: std::sync::atomic::AtomicBool,
    /// Calls of [`Runtime::running`] ([`FakeRuntime::looks`]).
    looks: std::sync::atomic::AtomicU64,
    /// The count of looks when each instance was last started: the pass that started it.
    started_at: Mutex<BTreeMap<Uuid, u64>>,
}

impl FakeHolds {
    async fn wait(&self, hold: &Mutex<Option<Arc<tokio::sync::Semaphore>>>) {
        use std::sync::atomic::Ordering::SeqCst;
        let hold = hold.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(hold) = hold {
            self.holding.fetch_add(1, SeqCst);
            if let Ok(p) = hold.acquire().await {
                p.forget();
            }
            self.holding.fetch_sub(1, SeqCst);
        }
    }
}

impl FakeRuntime {
    /// From now on, each start waits for a permit of `hold` (its count of starts moves once it
    /// started).
    pub fn hold_starts(&self, hold: Arc<tokio::sync::Semaphore>) {
        *self.5.starts.lock().unwrap_or_else(PoisonError::into_inner) = Some(hold);
    }

    /// From now on, each stop waits for a permit of `hold`, after its count of stops moved.
    pub fn hold_stops(&self, hold: Arc<tokio::sync::Semaphore>) {
        *self.5.stops.lock().unwrap_or_else(PoisonError::into_inner) = Some(hold);
    }

    /// From now on, whether what runs cannot be listed.
    pub fn unlisted(&self, unlisted: bool) {
        self.5
            .unlisted
            .store(unlisted, std::sync::atomic::Ordering::SeqCst);
    }

    /// As [`Self::unlisted`], and as if for [`UNLISTED_LONG`] already.
    pub fn unlisted_for_long(&self) {
        self.5.long.store(true, std::sync::atomic::Ordering::SeqCst);
        self.unlisted(true);
    }

    fn listed(&self) -> Result<(), String> {
        if self.5.unlisted.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("simulated list failure".into());
        }
        Ok(())
    }

    /// How many starts and stops wait for a permit now.
    pub fn holding(&self) -> usize {
        self.5.holding.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Which look started the instance last ([`Self::looks`] when it started): the agent's
    /// pass that started it.
    pub fn look_of_start(&self, uid: Uuid) -> Option<u64> {
        self.5
            .started_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&uid)
            .copied()
    }

    /// How many times what runs was asked (by the agent: once per pass over its instances, and
    /// once per retry tick without one; a test that asks counts too).
    pub fn looks(&self) -> u64 {
        self.5.looks.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many times the instance was started (a stop and a start again counts two).
    pub fn starts(&self, uid: Uuid) -> u32 {
        self.2
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&uid)
            .copied()
            .unwrap_or(0)
    }

    /// How many times a stop of the instance was tried (failed ones count).
    pub fn stops(&self, uid: Uuid) -> u32 {
        self.4
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&uid)
            .copied()
            .unwrap_or(0)
    }

    /// Whether it keeps state of the instance: started once and not forgotten since.
    pub fn keeps_state(&self, uid: Uuid) -> bool {
        self.1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&uid)
    }

    /// What a restart of the node does: no instance runs any more; the state of each stays.
    pub fn node_restarted(&self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// The process of the instance ends by itself (its guest shut down, or it crashed).
    pub fn ends(&self, uid: Uuid) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&uid);
    }

    /// The disks a running instance started with.
    pub fn disks(&self, uid: Uuid) -> Option<Vec<Disk>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&uid)
            .cloned()
    }
}

impl Runtime for FakeRuntime {
    fn kind(&self) -> Option<RuntimeKind> {
        None
    }

    fn instances_kept(&self) -> std::io::Result<usize> {
        Ok(self.1.lock().unwrap_or_else(PoisonError::into_inner).len())
    }

    fn keeps_state(&self, uid: Uuid) -> bool {
        Self::keeps_state(self, uid)
    }

    async fn start(&self, inst: &Instance, disks: &[Disk]) -> Result<(), String> {
        self.5.wait(&self.5.starts).await;
        self.listed()?;
        if inst.metadata.name.as_str().starts_with("fail-") {
            return Err("simulated start failure".into());
        }
        let mut running = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let std::collections::btree_map::Entry::Vacant(e) = running.entry(inst.metadata.uid) {
            e.insert(disks.to_vec());
            self.5
                .started_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(inst.metadata.uid, self.looks());
            *self
                .2
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(inst.metadata.uid)
                .or_default() += 1;
        }
        drop(running);
        if inst.metadata.name.as_str().starts_with("nostop-") {
            self.3
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(inst.metadata.uid);
        }
        self.1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(inst.metadata.uid);
        if inst.metadata.name.as_str().starts_with("ends-") {
            self.ends(inst.metadata.uid);
        }
        Ok(())
    }

    async fn attach(&self, uid: Uuid, disks: &[Disk]) -> Result<(), String> {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let have = m.get_mut(&uid).ok_or("not running")?;
        for d in disks {
            match have.iter_mut().find(|h| h.volume == d.volume) {
                Some(h) => h.size = h.size.max(d.size),
                None => have.push(d.clone()),
            }
        }
        Ok(())
    }

    async fn stop(&self, uid: Uuid) -> Result<(), String> {
        *self
            .4
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(uid)
            .or_default() += 1;
        self.5.wait(&self.5.stops).await;
        self.listed()?;
        if self
            .3
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&uid)
        {
            return Err("simulated stop failure".into());
        }
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&uid);
        Ok(())
    }

    async fn forget(&self, keep: &std::collections::BTreeSet<Uuid>) {
        self.1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|u| keep.contains(u));
    }

    /// `console of <uid>` for a running instance.
    async fn console_output(&self, uid: Uuid, max: u64) -> Result<Vec<u8>, String> {
        let running = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&uid);
        let mut out = if running {
            format!("console of {uid}").into_bytes()
        } else {
            vec![]
        };
        out.truncate(usize::try_from(max).unwrap_or(usize::MAX));
        Ok(out)
    }

    /// Says `console of <uid>` on connecting, then echoes what is typed; its guest is off once
    /// `poweroff` was typed.
    async fn console(&self, uid: Uuid) -> Result<Box<dyn ConsoleIo>, AttachError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if !self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&uid)
        {
            return Err(AttachError::Failed("not running".into()));
        }
        let (ours, mut guest) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            if guest
                .write_all(format!("console of {uid}\r\n").as_bytes())
                .await
                .is_err()
            {
                return;
            }
            let mut buf = [0; 256];
            while let Ok(n @ 1..) = guest.read(&mut buf).await {
                let off = buf[..n].starts_with(b"poweroff");
                if guest.write_all(&buf[..n]).await.is_err() || off {
                    return;
                }
            }
        });
        Ok(Box::new(ours))
    }

    async fn running(&self) -> Vec<Uuid> {
        self.5
            .looks
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let blind = self.listed().is_err();
        self.5
            .blind
            .store(blind, std::sync::atomic::Ordering::SeqCst);
        if blind {
            return Vec::new();
        }
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect()
    }

    fn unsettled(&self) -> bool {
        self.5.blind.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn unlisted_for(&self) -> Option<Duration> {
        let long = self.5.long.load(std::sync::atomic::Ordering::SeqCst);
        self.unsettled()
            .then_some(if long { UNLISTED_LONG } else { Duration::ZERO })
    }
}

/// How long what runs on a node cannot be listed before its instances say so ([`UNLISTED`]).
pub const UNLISTED_LONG: Duration = Duration::from_secs(60);

/// What an instance says, its phase left as last known, once its node could not list what runs for
/// [`UNLISTED_LONG`]. Its owner reads it.
pub const UNLISTED: &str = "its node cannot tell for now which instances run on it, and starts \
    none meanwhile: the phase shown is the last one known; if this lasts, ask the platform's \
    operator";

/// Why a node without the `compute` role does nothing with guests.
pub const NO_COMPUTE: &str = "this node does not have the compute role";

/// Why a node whose `compute` is being removed (its roles no longer hold it, instances remain)
/// starts no instance.
pub const COMPUTE_BEING_REMOVED: &str = "not started: this node's compute role is being removed";

/// What an instance says from the end of its process (#701) until it has run again for a while. Its
/// owner reads it.
pub const PROCESS_ENDED: &str = "its process ended (the guest shut itself down, or it crashed): it \
    is started again";

/// Why an instance is not started whose interfaces would have the name of another's on this node
/// (their uids end alike, [`crate::net::same_ports`]). Its owner reads it: it names no other.
pub const INTERFACES_TAKEN: &str = "not started: another instance on this node has the same \
    network interface name, made from the end of an instance's uid, and keeps it; this one starts \
    by itself once the other is gone; to have it run sooner, ask the platform's operator";

/// The runtime of a node by its roles ([`crate::roles`]): `None` on a node that constructs no guest
/// path (no `compute` and no instance of its own). It runs nothing, lists nothing, stops nothing,
/// keeps no instance and refuses every console; the agent does not reconcile instances with it
/// ([`Runtime::guests`]).
impl<R: Runtime> Runtime for Option<R> {
    fn kind(&self) -> Option<RuntimeKind> {
        self.as_ref().and_then(R::kind)
    }

    fn guests(&self) -> bool {
        self.as_ref().is_some_and(R::guests)
    }

    fn instances_kept(&self) -> std::io::Result<usize> {
        self.as_ref().map_or(Ok(0), R::instances_kept)
    }

    fn keeps_state(&self, uid: Uuid) -> bool {
        self.as_ref().is_some_and(|r| r.keeps_state(uid))
    }

    async fn start(&self, inst: &Instance, disks: &[Disk]) -> Result<(), String> {
        match self {
            Some(r) => r.start(inst, disks).await,
            None => Err(NO_COMPUTE.into()),
        }
    }

    async fn attach(&self, uid: Uuid, disks: &[Disk]) -> Result<(), String> {
        match self {
            Some(r) => r.attach(uid, disks).await,
            None => Err(NO_COMPUTE.into()),
        }
    }

    async fn stop(&self, uid: Uuid) -> Result<(), String> {
        match self {
            Some(r) => r.stop(uid).await,
            None => Err(NO_COMPUTE.into()),
        }
    }

    async fn running(&self) -> Vec<Uuid> {
        match self {
            Some(r) => r.running().await,
            None => Vec::new(),
        }
    }

    async fn forget(&self, keep: &std::collections::BTreeSet<Uuid>) {
        if let Some(r) = self {
            r.forget(keep).await;
        }
    }

    fn unsettled(&self) -> bool {
        self.as_ref().is_some_and(R::unsettled)
    }

    fn unlisted_for(&self) -> Option<Duration> {
        self.as_ref().and_then(R::unlisted_for)
    }

    async fn console_output(&self, uid: Uuid, max: u64) -> Result<Vec<u8>, String> {
        match self {
            Some(r) => r.console_output(uid, max).await,
            None => Err(NO_COMPUTE.into()),
        }
    }

    async fn console(&self, uid: Uuid) -> Result<Box<dyn ConsoleIo>, AttachError> {
        match self {
            Some(r) => r.console(uid).await,
            None => Err(AttachError::Failed(NO_COMPUTE.into())),
        }
    }
}
