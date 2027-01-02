//! Bringing the runtime in line with the assigned instances.

use crate::kept::Ports;
use crate::{AgentError, Disks, Runtime, backoff, budget, holds, net, runtime, sweep};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use tonic::transport::Channel;
use torngat_api::Scope;
use torngat_api::compute::{Instance, InstancePhase, PowerState, Runtime as RuntimeKind};
use torngat_proto::v1::InstanceReport;
use torngat_proto::v1::control_client::ControlClient;
use uuid::Uuid;

/// What the agent last told the controller about an instance (phase, generation, message), to
/// avoid repeating itself.
pub(crate) type Reported = BTreeMap<Uuid, (String, u64, String)>;

/// The instances the last pass left running, or waiting to be started again ([`reconcile`]).
pub(crate) type Runs = BTreeMap<Uuid, Run>;

#[derive(Debug, Clone, Copy)]
pub struct Run {
    /// When this agent started it, or found it running.
    since: tokio::time::Instant,
    /// How long after `since` it is not started again if it ends. Doubled at each end that is
    /// soon after a start ([`backoff::after_failure`]).
    hold: Duration,
    /// It was started because its process had ended.
    again: bool,
}

impl Run {
    fn new() -> Self {
        Self {
            since: tokio::time::Instant::now(),
            hold: backoff::after_failure(None),
            again: false,
        }
    }

    fn held(&self) -> bool {
        self.since.elapsed() < self.hold
    }

    /// Its next run, which starts now because this one ended.
    fn next(&self) -> Self {
        let soon = self.since.elapsed() < self.hold + backoff::FAILED_MAX;
        Self {
            hold: backoff::after_failure(soon.then_some(self.hold)),
            again: true,
            ..Self::new()
        }
    }
}

/// Whether the process of one of `runs` ended since the last pass (#701): one look at what runs. A
/// list that failed tells nothing.
pub(crate) async fn one_ended(runtime: &impl Runtime, runs: &Runs) -> bool {
    if runs.is_empty() {
        return false;
    }
    let up = runtime.running().await;
    runtime.unlisted_for().is_none() && runs.keys().any(|u| !up.contains(u))
}

/// What is said of `inst`, which is to run, while the node cannot tell what runs
/// ([`Runtime::unlisted_for`]): nothing at first; after [`runtime::UNLISTED_LONG`] the phase and the
/// generation last known, told by the caller with [`runtime::UNLISTED`]. They are what the node said
/// last (`last`), else what the instance's record holds. Nothing if that is `stopped`: only a stop
/// that succeeded says so.
fn last_known<'a>(
    inst: &Instance,
    last: Option<&'a (String, u64, String)>,
    unlisted: Duration,
) -> Option<(&'a str, u64)> {
    if unlisted < runtime::UNLISTED_LONG {
        return None;
    }
    if let Some((phase, generation, _)) = last {
        return (phase != "stopped").then_some((phase, *generation));
    }
    let phase = match inst.status.phase {
        InstancePhase::Stopped => return None,
        InstancePhase::Running => "running",
        InstancePhase::Stopping => "stopping",
        InstancePhase::Failed => "failed",
        // Not reported yet: it waits to be started.
        InstancePhase::Pending
        | InstancePhase::Scheduled
        | InstancePhase::Starting
        | InstancePhase::Deleting => "starting",
    };
    Some((phase, inst.status.observed_generation))
}

/// Stops instance `uid`; a failure is logged, unless what runs cannot be listed: that is logged
/// already, and the failure is reported.
async fn stop<R: Runtime>(runtime: &R, uid: Uuid) -> Result<(), String> {
    let result = runtime.stop(uid).await;
    if let Err(e) = &result
        && runtime.unlisted_for().is_none()
    {
        tracing::warn!(%uid, error = %e, "instance failed to stop");
    }
    result
}

pub(crate) fn locked(ports: &std::sync::Mutex<Ports>) -> std::sync::MutexGuard<'_, Ports> {
    ports
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Stops the suspended ones of `instances` together, at most [`holds::STOPS_AT_ONCE`] at a time: how
/// each stop ended. `standing` is asked again just before each stop.
async fn stop_suspended<R: Runtime>(
    runtime: &R,
    instances: &[&Instance],
    standing: impl Fn(&Scope) -> holds::Standing,
) -> Vec<(Uuid, Result<(), String>)> {
    use futures_util::StreamExt as _;
    let standing = &standing;
    let stops: Vec<_> = instances
        .iter()
        .map(|i| async move {
            if standing(&i.metadata.scope) != holds::Standing::Suspended {
                return None;
            }
            Some((i.metadata.uid, stop(runtime, i.metadata.uid).await))
        })
        .collect();
    let ended: Vec<_> = futures_util::stream::iter(stops)
        .buffer_unordered(holds::STOPS_AT_ONCE)
        .collect()
        .await;
    ended.into_iter().flatten().collect()
}

/// Brings the runtime in line with the assigned set and reports changes. An instance starts once
/// `disks` has them all, and a running one gets those added or grown since; one being deleted
/// (`metadata.delete_time`) is stopped as a stopped one is, never started. While `held` (the
/// node's `compute` is being removed: [`Kept::holds_starts`](crate::Kept::holds_starts)), asked
/// right before each start, none is started, each reported failed with
/// [`crate::runtime::COMPUTE_BEING_REMOVED`], while running ones are still managed, stopped and
/// reported. `standing` says whether an instance's project may run by the operator's suspensions
/// ([`holds`]), asked at each instance's turn, never once for the pass: a suspended one is stopped
/// as one wanted stopped is, reported with [`holds::SUSPENDED`] (at the first one's turn all are
/// stopped together, [`stop_suspended`]), and none is started unless it is
/// [`holds::Standing::Free`]. Each start begins only through `begin`, which holds it in the same
/// way or counts it in flight ([`Kept::begin_start`](crate::Kept::begin_start)) until it ends.
///
/// Two instances whose uids end alike have the same names for their interfaces
/// ([`net::same_ports`]): one that runs keeps them, assigned or not, and the other is not started
/// ([`crate::runtime::INTERFACES_TAKEN`]). While neither runs, the one that has run here goes
/// first, unless it is suspended. The names of one that ended or was stopped stay taken until the
/// datapath's next pass has removed its ports (`ports`, [`Ports`]). `taken` is left with the
/// assigned instances whose interfaces are another's that runs: they stay out of the datapath,
/// which would put that one's port on their network. It is left `None` when the runtime could not
/// say what runs and two assigned ones have the same names.
///
/// `runs` is left with those that run and are to run, and those that ended and wait for their
/// start. One of them that no longer runs at the next pass, of this session or a later one
/// ([`KeptState::runs`](crate::kept::KeptState::runs)), is started again, after a hold from its
/// last start that doubles while it keeps ending ([`Run`]), and reported `starting` with
/// [`crate::runtime::PROCESS_ENDED`] until it has run for the next hold: one that ends again and
/// again costs no report each time.
///
/// While the runtime cannot list what runs ([`Runtime::unlisted_for`]), any instance may run: none
/// is started, and that is not told as a state of one that is to run ([`last_known`]).
///
/// A report is sent only as `holdback` allows ([`budget`]); one the controller refuses for its
/// write budget is sent again, at its latest state, by a later pass. Starts and stops never wait
/// for it. Returns whether one should be looked at again soon (it
/// waits for its disks, failed to start, was started again, or the runtime could not tell whether
/// it runs).
#[allow(clippy::too_many_arguments)]
pub async fn reconcile<'s, R: Runtime>(
    client: &mut ControlClient<Channel>,
    runtime: &R,
    assigned: &[Instance],
    disks: impl Fn(&Instance) -> Disks,
    reported: &mut Reported,
    standing: impl Fn(&Scope) -> holds::Standing,
    held: impl Fn() -> bool,
    begin: impl Fn() -> Option<sweep::Begun<'s>>,
    ports: &std::sync::Mutex<Ports>,
    taken: &mut Option<BTreeSet<Uuid>>,
    runs: &mut Runs,
    holdback: &mut budget::HeldBack,
) -> Result<bool, AgentError> {
    let mut waiting = false;
    let mut running: BTreeSet<Uuid> = runtime.running().await.into_iter().collect();
    let unsettled = runtime.unsettled();
    // One unit that does not answer is still listed: only a list that failed says nothing.
    let unlisted = runtime.unlisted_for();
    waiting |= unsettled;
    let wanted: BTreeSet<Uuid> = assigned.iter().map(|i| i.metadata.uid).collect();

    // Anything running that is no longer assigned here is stopped.
    let mut keep = wanted.clone();
    // What runs, as this pass starts and stops instances.
    let mut up = running.clone();
    locked(ports).extend(running.iter().map(|u| (*u, true)));
    for uid in running.difference(&wanted) {
        if let Err(e) = runtime.stop(*uid).await {
            tracing::warn!(%uid, error = %e, "failed to stop unassigned instance");
            waiting = true;
            keep.insert(*uid);
        } else {
            up.remove(uid);
        }
        reported.remove(uid);
    }
    // The state of instances no longer here (deleted) goes, unless one may still run.
    if !unsettled {
        runtime.forget(&keep).await;
    }

    // What an instance is to do. Being deleted, it must not run: stopped (never started), and
    // reported stopped at the generation that carries the delete, which is what lets the
    // controller remove it. Suspended, likewise.
    let power = |i: &Instance, suspended: bool| match i.metadata.delete_time.is_some() || suspended
    {
        true => PowerState::Stopped,
        false => i.spec.power_state,
    };
    let to_start = |i: &Instance| {
        let suspended = standing(&i.metadata.scope) == holds::Standing::Suspended;
        power(i, suspended) == PowerState::Running
    };
    // The instance that has the names of `uid`'s interfaces: one that runs or whose ports may be
    // there, or one to be started that has run here, when `uid` has not.
    let holder = |uid: Uuid| {
        let mut others = assigned
            .iter()
            .filter(|i| to_start(i))
            .map(|i| i.metadata.uid);
        let ports = locked(ports);
        let there = ports.keys().copied().find(|o| net::same_ports(*o, uid));
        there.or_else(|| {
            others.find(|o| {
                net::same_ports(*o, uid) && runtime.keeps_state(*o) && !runtime.keeps_state(uid)
            })
        })
    };
    let to_run = assigned.iter().filter(|i| to_start(i));
    let to_run: BTreeSet<Uuid> = to_run.map(|i| i.metadata.uid).collect();
    runs.retain(|u, _| to_run.contains(u));
    let ended = || ("starting", crate::runtime::PROCESS_ENDED.to_owned());
    // The suspended instances stopped ahead of their turn ([`stop_suspended`]).
    let mut stopped = BTreeMap::new();
    for (at, inst) in assigned.iter().enumerate() {
        let uid = inst.metadata.uid;
        let mut gen_ = inst.metadata.generation;
        let deleting = inst.metadata.delete_time.is_some();
        // Nothing is awaited between this and the start below: no suspension can come in between.
        let stands = standing(&inst.metadata.scope);
        let suspended = stands == holds::Standing::Suspended;
        if suspended && !stopped.contains_key(&uid) {
            // With it, those after it.
            let more = assigned[at..].iter();
            let more: Vec<_> = more
                .filter(|i| !stopped.contains_key(&i.metadata.uid))
                .collect();
            for (uid, result) in stop_suspended(runtime, &more, &standing).await {
                if result.is_ok() {
                    // Resumed before its turn, it is not reported as running: the next pass
                    // starts it.
                    running.remove(&uid);
                    up.remove(&uid);
                }
                runs.remove(&uid);
                stopped.insert(uid, result);
            }
        }
        // It ran at the last pass, and its process ended since. Kept only while it waits to be
        // started again: anything else that holds it is its state.
        let before = match running.contains(&uid) || unlisted.is_some() {
            true => None,
            false => runs.remove(&uid),
        };
        let (phase, message) = match power(inst, suspended) {
            // Disks added or grown while it runs.
            PowerState::Running if running.contains(&uid) => {
                let d = disks(inst);
                match runtime.attach(uid, &d.ready).await {
                    Err(e) => {
                        tracing::warn!(%uid, error = %e, "cannot update the instance's disks");
                        waiting = true;
                        ("running", format!("cannot update its disks: {e}"))
                    }
                    Ok(()) => {
                        let run = runs.entry(uid).or_insert_with(Run::new);
                        run.again &= run.held();
                        waiting |= d.waiting.is_some() || run.again;
                        match d.waiting {
                            None if run.again => ended(),
                            why => ("running", why.unwrap_or_default()),
                        }
                    }
                }
            }
            // Not started while the node's `compute` is being removed; given back, the roles'
            // change makes a new pass.
            PowerState::Running if held() => {
                ("failed", crate::runtime::COMPUTE_BEING_REMOVED.to_owned())
            }
            // It may run: it is not started a second time, nor said not to run.
            PowerState::Running if let Some(since) = unlisted => {
                let Some(known) = last_known(inst, reported.get(&uid), since) else {
                    continue;
                };
                gen_ = known.1;
                (known.0, crate::runtime::UNLISTED.to_owned())
            }
            // The view that follows has it.
            PowerState::Running if stands == holds::Standing::Superseded => {
                runs.extend(before.map(|run| (uid, run)));
                continue;
            }
            PowerState::Running if stands == holds::Standing::Unknown => {
                runs.extend(before.map(|run| (uid, run)));
                ("starting", holds::NOT_TOLD.to_owned())
            }
            PowerState::Running if let Some(other) = holder(uid) => {
                tracing::warn!(%uid, %other,
                    "instance not started: another has the names of its interfaces");
                waiting = true;
                ("failed", crate::runtime::INTERFACES_TAKEN.to_owned())
            }
            PowerState::Running if let Some(run) = before.filter(Run::held) => {
                runs.insert(uid, run);
                waiting = true;
                ended()
            }
            PowerState::Running => match disks(inst) {
                Disks {
                    waiting: Some(e), ..
                } => {
                    runs.extend(before.map(|run| (uid, run)));
                    waiting = true;
                    ("starting", e)
                }
                Disks { ready: d, .. } => match begin() {
                    // Held since the check above (roles kept meanwhile).
                    None => ("failed", crate::runtime::COMPUTE_BEING_REMOVED.to_owned()),
                    Some(begun) => {
                        // Kept if the start fails, or the session ends during it.
                        runs.extend(before.map(|run| (uid, run)));
                        let started = runtime.start(inst, &d).await;
                        begun.end();
                        match started {
                            Ok(()) => {
                                up.insert(uid);
                                locked(ports).insert(uid, true);
                                let again = before.is_some();
                                runs.insert(uid, before.map_or_else(Run::new, |r| r.next()));
                                waiting |= again;
                                match again {
                                    true => ended(),
                                    false => ("running", String::new()),
                                }
                            }
                            Err(e) => {
                                tracing::warn!(%uid, error = %e, "instance failed to start");
                                waiting = true;
                                ("failed", e)
                            }
                        }
                    }
                },
            },
            PowerState::Stopped => {
                // Also of a suspension resumed while it was being stopped.
                runs.remove(&uid);
                let result = match stopped.remove(&uid) {
                    Some(result) => result,
                    None => stop(runtime, uid).await,
                };
                match result {
                    Ok(()) => {
                        up.remove(&uid);
                        let why = if suspended && !deleting {
                            holds::SUSPENDED
                        } else {
                            ""
                        };
                        ("stopped", why.to_owned())
                    }
                    Err(e) => {
                        waiting = true;
                        ("failed", e)
                    }
                }
            }
        };
        let message = sanitize(&message);
        let now = (phase.to_owned(), gen_, message);
        if reported.get(&uid) == Some(&now) {
            continue;
        }
        if !holdback.allows(
            instance_gives_back(
                inst,
                phase,
                reported.get(&uid).map(|(p, g, _)| (p.as_str(), *g)),
            ),
            tokio::time::Instant::now(),
        ) {
            continue;
        }
        let (phase, _, message) = &now;
        let Scope::Project { org, project } = &inst.metadata.scope else {
            continue;
        };
        let runtime_name = match runtime.kind() {
            Some(RuntimeKind::Qemu) => "qemu",
            Some(RuntimeKind::CloudHypervisor) => "cloud_hypervisor",
            None => "",
        };
        let report = client
            .report_instance(InstanceReport {
                org: org.to_string(),
                project: project.to_string(),
                name: inst.metadata.name.to_string(),
                uid: uid.to_string(),
                phase: phase.clone(),
                observed_generation: gen_,
                runtime: runtime_name.into(),
                message: message.clone(),
            })
            .await;
        match report {
            Ok(_) => {
                holdback.taken();
                reported.insert(uid, now);
            }
            // Refused for the write budget: not marked as sent, the session goes on.
            Err(s) if holdback.refused(&s, tokio::time::Instant::now(), backoff::spread_seed()) => {
            }
            // A rejected report concerns this instance only (e.g. just reassigned or deleted):
            // keep reconciling the others.
            Err(s)
                if matches!(
                    s.code(),
                    tonic::Code::InvalidArgument
                        | tonic::Code::PermissionDenied
                        | tonic::Code::NotFound
                ) =>
            {
                tracing::warn!(%uid, status = %s, "report rejected");
            }
            Err(s) => return Err(s.into()),
        }
    }
    for (uid, still) in locked(ports).iter_mut() {
        *still = up.contains(uid) || unsettled;
    }
    let alike = |of: &BTreeSet<Uuid>, u: Uuid| of.iter().any(|o| net::same_ports(*o, u));
    *taken = if unlisted.is_some() && wanted.iter().any(|u| alike(&wanted, *u)) {
        None
    } else {
        // What the runtime could not tell about may run still: none is let in for that.
        let mut out = taken.take().unwrap_or_default();
        out.retain(|u| unsettled && !up.contains(u));
        out.extend(wanted.iter().filter(|u| alike(&up, **u)));
        Some(out)
    };
    Ok(waiting)
}

/// Whether a report of `inst` in `phase` gives back, so is never held back: it is the one that
/// newly confirms the instance's delete, as the controller exempts it (`confirms_delete`, #158).
/// That is: marked deleted, stopped (reported at the generation that carries the delete), and not
/// already reported so (`last`: the phase and generation last sent). Any other report of a deleting
/// instance (a stop that failed) costs a write the controller charges, and waits for the hint like
/// the rest. Public for the load tool's fake nodes, which hold back as the agent does.
///
/// Residual: when the agent's last report in this session is not what the store holds (a new
/// session after a restart or reconnect, `None`, or another writer such as a restore), a stopped
/// report of an instance being deleted is sent as a give-back. The controller writes nothing if the
/// stored state is unchanged; otherwise it charges at most one write per such instance per session.
pub fn instance_gives_back(inst: &Instance, phase: &str, last: Option<(&str, u64)>) -> bool {
    inst.metadata.delete_time.is_some()
        && phase == "stopped"
        && last.is_none_or(|(p, g)| p != "stopped" || g < inst.metadata.generation)
}

/// Longest message the controller accepts.
const MAX_MESSAGE: usize = 1024;

/// Makes runtime error text acceptable to the controller: no control characters, bounded length.
pub fn sanitize(m: &str) -> String {
    sanitize_to(m, MAX_MESSAGE)
}

/// `m` without hidden characters (made spaces), cut to at most `max` bytes.
pub fn sanitize_to(m: &str, max: usize) -> String {
    let mut out = String::new();
    for c in m.chars() {
        let c = if torngat_api::is_hidden(c) { ' ' } else { c };
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The hold of an instance that keeps ending soon after its start doubles from 10 seconds to 5
    /// minutes, and begins again at 10 seconds after a long run.
    #[tokio::test(start_paused = true)]
    async fn an_instance_that_keeps_ending_is_held_longer_each_time() {
        let mut run = Run::new();
        let mut holds = Vec::new();
        for _ in 0..7 {
            holds.push(run.hold.as_secs());
            tokio::time::advance(run.hold - Duration::from_millis(1)).await;
            assert!(run.held());
            tokio::time::advance(Duration::from_millis(1)).await;
            assert!(!run.held());
            run = run.next();
            assert!(run.again);
        }
        assert_eq!(holds, [10, 20, 40, 80, 160, 300, 300]);
        tokio::time::advance(run.hold + backoff::FAILED_MAX).await;
        assert_eq!(run.next().hold.as_secs(), 10);
    }

    /// Only the report that newly confirms a delete gives back, as the controller's exempt write.
    #[test]
    fn only_the_report_that_confirms_a_delete_gives_back() {
        let inst = |deleting: bool| -> Instance {
            let mut m = serde_json::json!({"name": "vm-1", "uid": Uuid::now_v7(), "generation": 2,
                "scope": {"kind": "project", "org": "acme", "project": "web"}});
            if deleting {
                m["delete_time"] = "2026-12-04T00:00:00Z".into();
            }
            serde_json::from_value(serde_json::json!({
                "metadata": m, "spec": {"vcpus": 1, "memory_mib": 256},
            }))
            .unwrap()
        };
        let deleting = inst(true);
        // Stopped at the delete's generation, not reported so before (`None`: also after an agent
        // session, the residual: the last report of a session is none): gives back.
        assert!(instance_gives_back(&deleting, "stopped", None));
        assert!(instance_gives_back(
            &deleting,
            "stopped",
            Some(("running", 1))
        ));
        assert!(instance_gives_back(
            &deleting,
            "stopped",
            Some(("stopped", 1))
        ));
        // Stopped at that generation already: not new.
        assert!(!instance_gives_back(
            &deleting,
            "stopped",
            Some(("stopped", 2))
        ));
        // A failed stop at the same generation, then stopped: gives back.
        assert!(instance_gives_back(
            &deleting,
            "stopped",
            Some(("failed", 2))
        ));
        // Deleting, but not stopped (a stop that failed, or still going): charged.
        for phase in ["failed", "running", "starting"] {
            assert!(!instance_gives_back(&deleting, phase, None), "{phase}");
        }
        // Not deleting: charged, stopped or not.
        assert!(!instance_gives_back(&inst(false), "stopped", None));
    }

    /// A disk that leaves the node's set (#571: another record says its uid) does not leave the running
    /// instance that has it, which goes on, and says what it waits for.
    #[tokio::test]
    async fn a_running_instance_keeps_a_disk_that_leaves_the_set() {
        let inst: Instance = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "vm", "uid": Uuid::now_v7(), "generation": 1,
                         "scope": {"kind": "project", "org": "acme", "project": "web"}},
            "spec": {"vcpus": 1, "memory_mib": 64, "power_state": "running",
                     "disks": [{"volume": "data"}]},
            "status": {},
        }))
        .unwrap();
        let disk = runtime::Disk {
            volume: Uuid::now_v7(),
            attachment: crate::storage::Attachment::writable("/dev/none"),
            boot: false,
            size: 1 << 30,
            throttle: Default::default(),
        };
        let runtime = runtime::FakeRuntime::default();
        runtime
            .start(&inst, std::slice::from_ref(&disk))
            .await
            .unwrap();
        let mut client =
            ControlClient::new(Channel::from_static("http://127.0.0.1:9").connect_lazy());
        let gone = |_: &Instance| Disks {
            ready: Vec::new(),
            waiting: Some("waiting for volume data".into()),
        };
        // Reported already, so that nothing is sent (no controller here).
        let now = (
            "running".to_owned(),
            1,
            "waiting for volume data".to_owned(),
        );
        let mut reported = Reported::from([(inst.metadata.uid, now)]);
        let waiting = reconcile(
            &mut client,
            &runtime,
            std::slice::from_ref(&inst),
            gone,
            &mut reported,
            |_| holds::Standing::Free,
            || false,
            || None,
            &std::sync::Mutex::default(),
            &mut None,
            &mut std::collections::BTreeMap::new(),
            &mut budget::HeldBack::default(),
        )
        .await
        .unwrap();
        assert!(waiting);
        assert_eq!(runtime.running().await, [inst.metadata.uid]);
        assert_eq!(runtime.disks(inst.metadata.uid), Some(vec![disk]));
    }

    #[test]
    fn sanitize_bounds_and_strips() {
        assert_eq!(sanitize("a\nb\tc"), "a b c");
        let long = "é".repeat(2000);
        let s = sanitize(&long);
        assert!(s.len() <= MAX_MESSAGE && s.chars().all(|c| c == 'é'));
    }
}
