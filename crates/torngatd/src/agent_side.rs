//! The agent's side of a node's two programs (#144 step 1, S1-6): it serves the local socket the
//! controller program asks on ([`Local`]), starts and stops that program ([`Supervisor`]), and
//! acts on what the controller tells the node of its membership ([`membership`]), writing
//! `node.json` only. It never opens the controller's directory: what is done there (a member's
//! first start, its store, a wipe) is done by the controller program as its own user, which the
//! agent starts for it. A source test keeps this module free of the controller's crates and of
//! its directory's paths (`the_agent_side_names_nothing_of_the_controller`).
//!
//! In the child form (tests only, refused as root), the "controller user" is the agent's own and
//! the program runs as a child process of the agent, ended with it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use torngat_api::node::{ClearedMembership, ClearingMembership, HeldMembership, MembershipReport};
use torngat_local::message::{
    Certificate, Chain, Code, Csr, Member, Membership, NodeCsr, Outcome, Refusal, Report,
};

use crate::{NodeConfig, Res, Role, member};

/// The controller program's unit.
pub(crate) const CONTROLLER_UNIT: &str = "torngat-controller.service";
/// The unit that empties the controller's directory once a membership ended.
pub(crate) const WIPE_UNIT: &str = "torngat-controller-wipe.service";
/// The unit that empties the serving program's directory after it (#144 S2-6f).
pub(crate) const SERVE_WIPE_UNIT: &str = "torngat-controller-serve-wipe.service";
/// The unit that empties the operators' program's directory after both (#571).
pub(crate) const PLATFORM_WIPE_UNIT: &str = "torngat-controller-platform-wipe.service";
/// The unit that empties the customers' program's directory, the last (#571).
pub(crate) const TENANT_WIPE_UNIT: &str = "torngat-controller-tenant-wipe.service";
/// The controller program's user (and group).
pub(crate) const CONTROLLER_USER: &str = "torngat-controller";

/// How long a stop of the controller program in the child form waits before it kills it (as
/// `TimeoutStopSec=`).
const CHILD_STOP_LIMIT: Duration = Duration::from_secs(120);
/// The wait before a child that failed is started again (as `RestartSec=`).
const CHILD_RESTART: Duration = Duration::from_secs(2);
/// How long a report of the controller program counts: it reports at least every ten seconds.
const REPORT_STALE: Duration = Duration::from_secs(30);
/// The wait before an instruction that failed is tried again.
const RETRY: Duration = Duration::from_secs(60);
/// The wait before a leave the controller program's guard held back is asked again: its report
/// comes about once a second.
const HELD_RETRY: Duration = Duration::from_secs(1);
/// How often the same refusal to act on the membership is logged while it persists (it is tried
/// again every [`HELD_RETRY`] when held, and the first one is logged at once).
const ACT_ERROR_EVERY: Duration = Duration::from_secs(60);

/// What [`note_act_result`] remembers of the refusals to act on the membership: when the last was
/// logged, and its text.
#[derive(Default)]
struct ActLogged(Option<(std::time::Instant, String)>);

/// Whether the result of an attempt to act on the membership (`error`: the refusal's text, `None`
/// for a success) is logged now: a refusal is, at once when it is the first since a success or its
/// text changed, and otherwise at most once per [`ACT_ERROR_EVERY`]. A success resets it.
fn note_act_result(last: &mut ActLogged, error: Option<&str>, now: std::time::Instant) -> bool {
    let Some(text) = error else {
        last.0 = None;
        return false;
    };
    if let Some((at, said)) = &last.0
        && said == text
        && now.saturating_duration_since(*at) < ACT_ERROR_EVERY
    {
        return false;
    }
    last.0 = Some((now, text.to_owned()));
    true
}

/// The uid and gid of `user` in `/etc/passwd` (the controller user, made by `sysusers.d`).
pub(crate) fn user_ids(passwd: &str, user: &str) -> Option<(u32, u32)> {
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next()? == user).then_some(())?;
        let _password = f.next()?;
        Some((f.next()?.parse().ok()?, f.next()?.parse().ok()?))
    })
}

/// How the agent starts and stops the controller program.
pub(crate) enum Supervisor {
    /// Its units, through systemd: a node.
    Systemd,
    /// A child process of the agent: tests.
    Child(Child),
    /// Started and stopped by the test, as systemd would, not a child of the agent (which only
    /// runs the wipe, as a child): process tests of the agent's death or restart.
    External(Child),
    /// The program's parts in this process (unit tests of the membership loop).
    #[cfg(test)]
    Test(Arc<dyn Program>),
}

/// What a unit test runs in place of the controller program ([`Supervisor::Test`]).
#[cfg(test)]
pub(crate) trait Program: Send + Sync {
    fn start(&self) -> Pending<'_>;
    fn stop(&self) -> Pending<'_>;
    fn wipe(&self) -> Pending<'_>;
}

/// Whose directory a wipe empties.
#[derive(Clone, Copy)]
enum Wipes {
    Controller,
    Serving,
    Platform,
    Tenant,
}

#[cfg(test)]
pub(crate) type Pending<'a> = std::pin::Pin<Box<dyn Future<Output = Res<()>> + Send + 'a>>;

/// The controller program, its serving program, its scheduling program, the operators' and the
/// customers' program as child processes (tests), as their units run them: started in that order
/// and stopped in the reverse one. Each is started again after a failure while it is wanted,
/// stopped with SIGTERM, and ends when the agent ends (its standard input, a pipe from the agent,
/// closes: `--with-parent`).
pub(crate) struct Child {
    exe: PathBuf,
    /// The controller program's `--data` and `--socket`.
    at: [std::ffi::OsString; 4],
    controller: Process,
    serving: Process,
    scheduling: Process,
    platform: Process,
    tenant: Process,
}

/// One of the five: its arguments and its process.
struct Process {
    exe: PathBuf,
    args: Vec<std::ffi::OsString>,
    state: Arc<tokio::sync::Mutex<ChildState>>,
}

#[derive(Default)]
struct ChildState {
    process: Option<tokio::process::Child>,
    wanted: bool,
    /// Whether [`restart_on_failure`] watches it (from the first start on).
    watched: bool,
    /// The exit status of its last process that ended while wanted (as the unit's
    /// `ExecMainStatus`).
    exit: Option<i32>,
}

/// Where the controller program of the child form, whose directory is `data`, binds its seam's
/// sockets: `<data>.seam` (`--seam-dir`).
pub(crate) fn seam_dir(data: &Path) -> PathBuf {
    data.with_extension("seam")
}

/// The serving program's directory in the child form, beside the controller program's `data`:
/// its name with `-serve`, as on a node.
pub(crate) fn serving_dir(data: &Path) -> PathBuf {
    beside(data, "-serve")
}

/// The operators' program's directory, as [`serving_dir`]: with `-platform`.
pub(crate) fn platform_dir(data: &Path) -> PathBuf {
    beside(data, "-platform")
}

/// The customers' program's directory, as [`serving_dir`]: with `-tenant`.
pub(crate) fn tenant_dir(data: &Path) -> PathBuf {
    beside(data, "-tenant")
}

fn beside(data: &Path, end: &str) -> PathBuf {
    let mut name = data.file_name().unwrap_or_default().to_os_string();
    name.push(end);
    data.with_file_name(name)
}

impl Child {
    /// The five programs of `exe`: the controller program on `data` and the agent's `socket`, the
    /// serving program with `listeners`, of which the controller program is given `--control`, the
    /// scheduling program with no more than where the others' sockets are, the operators' and
    /// the customers' program each with its directory and the listeners that are its own
    /// ([`crate::platform::FLAGS`], [`crate::tenant::FLAG`]).
    pub(crate) fn new(
        exe: PathBuf,
        data: PathBuf,
        socket: PathBuf,
        listeners: Vec<std::ffi::OsString>,
    ) -> Self {
        // The seam's sockets beside the controller program's directory, made by itself (#144
        // S2-6d): a node's root steps have no part in the child form.
        let common = |program: &str| -> Vec<std::ffi::OsString> {
            vec![
                program.into(),
                "--with-parent".into(),
                "--seam-dir".into(),
                seam_dir(&data).into(),
            ]
        };
        let mut serving = common("serve");
        serving.extend(["--data".into(), serving_dir(&data).into()]);
        let mut controller = common("controller");
        if let Some(i) = listeners.iter().position(|f| f == "--control") {
            controller.extend(listeners.iter().skip(i).take(2).cloned());
        }
        let scheduling = common("schedule");
        let mut platform = common("platform");
        platform.extend(["--data".into(), platform_dir(&data).into()]);
        let mut tenant = common("tenant");
        tenant.extend(["--data".into(), tenant_dir(&data).into()]);
        for flag in listeners.chunks(2) {
            let program = match flag[0].to_str() {
                Some(crate::tenant::FLAG) => &mut tenant,
                Some(f) if crate::platform::FLAGS.contains(&f) => &mut platform,
                _ => &mut serving,
            };
            program.extend_from_slice(flag);
        }
        let at = [
            "--data".into(),
            data.into(),
            "--socket".into(),
            socket.into(),
        ];
        controller.extend(at.iter().cloned());
        let process = |args| Process {
            exe: exe.clone(),
            args,
            state: Arc::default(),
        };
        Self {
            at,
            controller: process(controller),
            serving: process(serving),
            scheduling: process(scheduling),
            platform: process(platform),
            tenant: process(tenant),
            exe,
        }
    }

    async fn start(&self) -> Res<()> {
        self.controller.start().await?;
        self.serving.start().await?;
        self.scheduling.start().await?;
        self.platform.start().await?;
        self.tenant.start().await
    }

    async fn stop(&self) -> Res<()> {
        self.tenant.stop().await?;
        self.platform.stop().await?;
        self.scheduling.stop().await?;
        self.serving.stop().await?;
        self.controller.stop().await
    }

    /// `torngatd controller-wipe`, `serve-wipe`, `platform-wipe` or `tenant-wipe`, waited for (it
    /// does not follow the agent's end: short, and its standard input is closed at once).
    async fn wipe(&self, whose: Wipes) -> Res<()> {
        let (wipe, args) = match whose {
            Wipes::Controller => ("controller-wipe", self.at.to_vec()),
            Wipes::Serving => {
                let data = serving_dir(Path::new(&self.at[1]));
                ("serve-wipe", vec!["--data".into(), data.into()])
            }
            Wipes::Platform => {
                let data = platform_dir(Path::new(&self.at[1]));
                ("platform-wipe", vec!["--data".into(), data.into()])
            }
            Wipes::Tenant => {
                let data = tenant_dir(Path::new(&self.at[1]));
                ("tenant-wipe", vec!["--data".into(), data.into()])
            }
        };
        let status = tokio::process::Command::new(&self.exe)
            .arg(wipe)
            .args(args)
            .stdin(std::process::Stdio::null())
            .status()
            .await?;
        if !status.success() {
            return Err(Box::new(WipeFailed {
                status: status.code(),
                why: format!("torngatd {wipe} ended with {status}"),
            }));
        }
        Ok(())
    }
}

impl Process {
    fn spawn(exe: &Path, args: &[std::ffi::OsString]) -> std::io::Result<tokio::process::Child> {
        tokio::process::Command::new(exe)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .spawn()
    }

    async fn start(&self) -> Res<()> {
        let mut s = self.state.lock().await;
        s.wanted = true;
        let running = match s.process.as_mut() {
            Some(p) => p.try_wait()?.is_none(),
            None => false,
        };
        if !running {
            s.process = Some(Self::spawn(&self.exe, &self.args)?);
            // The new process has not ended: no exit status of its own yet.
            s.exit = None;
        }
        if !std::mem::replace(&mut s.watched, true) {
            tokio::spawn(restart_on_failure(
                self.state.clone(),
                self.exe.clone(),
                self.args.clone(),
            ));
        }
        Ok(())
    }

    async fn stop(&self) -> Res<()> {
        let mut s = self.state.lock().await;
        s.wanted = false;
        let Some(mut p) = s.process.take() else {
            return Ok(());
        };
        let pid = p
            .id()
            .and_then(|id| rustix::process::Pid::from_raw(i32::try_from(id).ok()?));
        if let Some(pid) = pid {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        if tokio::time::timeout(CHILD_STOP_LIMIT, p.wait())
            .await
            .is_err()
        {
            p.start_kill()?;
            p.wait().await?;
        }
        Ok(())
    }
}

/// The wipe ended with a failure: its exit status, when known ([`wipe_reason`]).
#[derive(Debug)]
struct WipeFailed {
    status: Option<i32>,
    why: String,
}

impl std::fmt::Display for WipeFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for WipeFailed {}

/// The reason a failed wipe gives the membership in the node's status (`clearing`, RR-2, owner's
/// decision Q50 a), from its exit status alone: its refusals for want of evidence, for a directory
/// held and for a recovery cut short each have their own; anything else, or no status known, is
/// `unknown` (the log says which).
fn wipe_reason(e: &(dyn std::error::Error + 'static)) -> &'static str {
    use torngat_api::node::{
        CLEARING_BUSY, CLEARING_NO_EVIDENCE, CLEARING_RECOVERY_CUT_SHORT, CLEARING_UNKNOWN,
    };
    let status = e.downcast_ref::<WipeFailed>().and_then(|w| w.status);
    [
        (crate::EXIT_NO_EVIDENCE, CLEARING_NO_EVIDENCE),
        (crate::EXIT_BUSY, CLEARING_BUSY),
        (crate::EXIT_RECOVERY_CUT_SHORT, CLEARING_RECOVERY_CUT_SHORT),
    ]
    .into_iter()
    .find_map(|(exit, reason)| (status == Some(i32::from(exit))).then_some(reason))
    .unwrap_or(CLEARING_UNKNOWN)
}

/// Starts the child again, after [`CHILD_RESTART`], when it ended with a failure while it is
/// wanted (as `Restart=on-failure`).
async fn restart_on_failure(
    state: Arc<tokio::sync::Mutex<ChildState>>,
    exe: PathBuf,
    args: Vec<std::ffi::OsString>,
) {
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let failed = {
            let mut s = state.lock().await;
            let wanted = s.wanted;
            match s.process.as_mut().map(tokio::process::Child::try_wait) {
                Some(Ok(Some(status))) if wanted => {
                    s.process = None;
                    s.exit = status.code();
                    (!status.success()).then_some(status)
                }
                _ => None,
            }
        };
        let Some(status) = failed else {
            continue;
        };
        let program = args.first().map(|a| a.display().to_string());
        tracing::warn!(%status, ?program, "a controller's program ended with a failure: started again");
        tokio::time::sleep(CHILD_RESTART).await;
        let mut s = state.lock().await;
        if s.wanted && s.process.is_none() {
            match Process::spawn(&exe, &args) {
                Ok(p) => {
                    s.process = Some(p);
                    s.exit = None;
                }
                Err(e) => {
                    tracing::error!(error = %e, ?program, "cannot start a controller's program")
                }
            }
        }
    }
}

/// `systemctl <verb> <unit>`; an error when it fails.
async fn systemctl(verb: &str, unit: &str) -> Res<()> {
    let out = tokio::process::Command::new("/usr/bin/systemctl")
        .args([verb, unit])
        .output()
        .await?;
    if !out.status.success() {
        return Err(format!(
            "systemctl {verb} {unit}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    Ok(())
}

/// The last exit status of `unit` (`ExecMainStatus`), while it waits to be started again or
/// failed; `None` when it cannot be read or the unit is in another state (its process running:
/// a status read then would be its own, not yet ended).
async fn exec_main_status(unit: &str) -> Option<i32> {
    ended_status(&show(unit).await?)
}

/// `systemctl show` of `unit`'s invocation and last exit (`None` when it cannot be read).
async fn show(unit: &str) -> Option<String> {
    let out = tokio::process::Command::new("/usr/bin/systemctl")
        .args([
            "show",
            "--property=InvocationID,SubState,ExecMainCode,ExecMainStatus",
            unit,
        ])
        .output()
        .await
        .ok()?;
    out.status.success().then_some(())?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The value of property `name` in `systemctl show`'s `text`.
fn property<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
        .map(str::trim)
}

/// The exit status of a start of a unit that failed, from `systemctl show` read `before` the start
/// and `after` it: only when the unit ran in this start (its `InvocationID`, not empty, is not the
/// one before it), else `None` (the status of an earlier run, or one that cannot be told apart
/// from it: the reason is then `unknown`). [`ended_status`] then.
fn status_of_this_start(before: Option<&str>, after: &str) -> Option<i32> {
    let ran = property(after, "InvocationID").filter(|id| !id.is_empty())?;
    let was = property(before?, "InvocationID");
    (was != Some(ran)).then(|| ended_status(after)).flatten()
}

/// [`exec_main_status`] from `systemctl show`'s `text`: the status only when the unit is in
/// `auto-restart` (or `auto-restart-queued`) or `failed` and its main process exited (`ExecMainCode` 1, `CLD_EXITED`: not
/// killed by a signal).
fn ended_status(text: &str) -> Option<i32> {
    let value = |name: &str| property(text, name);
    // `auto-restart-queued`: systemd 254 and later, once the restart's timer ran out.
    let waiting = matches!(
        value("SubState"),
        Some("auto-restart" | "auto-restart-queued" | "failed")
    );
    (waiting && value("ExecMainCode") == Some("1"))
        .then(|| value("ExecMainStatus")?.parse().ok())
        .flatten()
}

/// The controller program's refusal to start that its exit status `exit` tells (the program's
/// word: [`crate::EXIT_RECOVERY_CUT_SHORT`] is a recovery cut short); `None` for any other.
pub(crate) fn refusal(exit: Option<i32>) -> Option<&'static str> {
    (exit == Some(i32::from(crate::EXIT_RECOVERY_CUT_SHORT)))
        .then_some(torngat_api::node::CONTROLLER_REFUSAL_RECOVERY_CUT_SHORT)
}

/// The refusal to report next, `was` the one reported: none once a fresh report of the program
/// came (`fresh`) or `node.json` has no member section (`member`: the program is not wanted);
/// otherwise the one the last exit status tells ([`refusal`]), or else the one reported, kept: a
/// status of no refusal (none known, the program started again and running) does not clear it.
fn next_refusal(
    was: Option<&'static str>,
    fresh: bool,
    member: bool,
    exit: Option<i32>,
) -> Option<&'static str> {
    if fresh || !member {
        return None;
    }
    refusal(exit).or(was)
}

impl Supervisor {
    /// The controller program's last exit status: the unit's, or its child's; `None` when not
    /// known (the External form, which the test starts, and unit tests).
    async fn last_exit(&self) -> Option<i32> {
        match self {
            Self::Systemd => exec_main_status(CONTROLLER_UNIT).await,
            Self::Child(c) => c.controller.state.lock().await.exit,
            Self::External(_) => None,
            #[cfg(test)]
            Self::Test(_) => None,
        }
    }

    /// Starts the controller program if it does not run.
    pub(crate) async fn start(&self) -> Res<()> {
        match self {
            Self::Systemd => systemctl("start", CONTROLLER_UNIT).await,
            Self::Child(c) => c.start().await,
            Self::External(_) => Ok(()),
            #[cfg(test)]
            Self::Test(p) => p.start().await,
        }
    }

    /// Starts it again: it reads the node's membership anew.
    pub(crate) async fn restart(&self) -> Res<()> {
        match self {
            Self::Systemd => systemctl("restart", CONTROLLER_UNIT).await,
            Self::Child(c) => {
                c.stop().await?;
                c.start().await
            }
            Self::External(_) => Ok(()),
            #[cfg(test)]
            Self::Test(p) => {
                p.stop().await?;
                p.start().await
            }
        }
    }

    /// Stops it, and waits until it ended.
    pub(crate) async fn stop(&self) -> Res<()> {
        match self {
            Self::Systemd => systemctl("stop", CONTROLLER_UNIT).await,
            Self::Child(c) => c.stop().await,
            Self::External(_) => Ok(()),
            #[cfg(test)]
            Self::Test(p) => p.stop().await,
        }
    }

    /// Empties what an ended membership left, and waits until it is done: the controller's
    /// directory, as the controller user (`torngatd controller-wipe`, which refuses without the
    /// program's own evidence that the membership ended), and only once that exited 0 the serving
    /// program's, as its user (`torngatd serve-wipe`, #144 S2-6f), then the operators' program's
    /// and the customers' program's, as their own (`platform-wipe`, `tenant-wipe`, #571). Done only
    /// when each exited 0; a failure of any is the wipe's, tried again from the first.
    pub(crate) async fn wipe(&self) -> Res<()> {
        self.wipe_one(Wipes::Controller).await?;
        self.wipe_one(Wipes::Serving).await?;
        // Where one never was, there is nothing to empty: a base image from before its user makes
        // none, and its wipe, which runs as that user, would fail there for good.
        let (platform, tenant) = self.api_dirs();
        for (dir, wipe) in [(platform, Wipes::Platform), (tenant, Wipes::Tenant)] {
            if crate::may_exist(&dir) {
                self.wipe_one(wipe).await?;
            }
        }
        Ok(())
    }

    /// The directories of the operators' and of the customers' program.
    fn api_dirs(&self) -> (PathBuf, PathBuf) {
        match self {
            Self::Child(c) | Self::External(c) => {
                let data = Path::new(&c.at[1]);
                (platform_dir(data), tenant_dir(data))
            }
            _ => (crate::platform::DATA.into(), crate::tenant::DATA.into()),
        }
    }

    /// One of the four. A failure carries the wipe's exit status when it is known
    /// ([`WipeFailed`]): the unit's once it failed, or the child's.
    async fn wipe_one(&self, whose: Wipes) -> Res<()> {
        match self {
            Self::Systemd => {
                let unit = match whose {
                    Wipes::Controller => WIPE_UNIT,
                    Wipes::Serving => SERVE_WIPE_UNIT,
                    Wipes::Platform => PLATFORM_WIPE_UNIT,
                    Wipes::Tenant => TENANT_WIPE_UNIT,
                };
                // The unit's status counts only for a run of this start (a failed unit keeps the
                // status of its last run when a start does not run it).
                let before = show(unit).await;
                match systemctl("start", unit).await {
                    Ok(()) => Ok(()),
                    Err(e) => Err(Box::new(WipeFailed {
                        status: show(unit)
                            .await
                            .and_then(|after| status_of_this_start(before.as_deref(), &after)),
                        why: e.to_string(),
                    })),
                }
            }
            Self::Child(c) | Self::External(c) => c.wipe(whose).await,
            #[cfg(test)]
            Self::Test(p) => match whose {
                Wipes::Controller => p.wipe().await,
                // Its own tests run the child form.
                Wipes::Serving | Wipes::Platform | Wipes::Tenant => Ok(()),
            },
        }
    }

    /// When the agent stops: the child form's program ends with it; the unit is left running (a
    /// restart of the agent does not restart the controller program).
    pub(crate) async fn at_agent_stop(&self) -> Res<()> {
        match self {
            Self::Systemd | Self::External(_) => Ok(()),
            Self::Child(c) => c.stop().await,
            #[cfg(test)]
            Self::Test(p) => p.stop().await,
        }
    }
}

/// The agent's socket handler: answers from `node.json` and the node's identity, relays the
/// certificate requests on the agent's control connection, and keeps the program's last report.
pub(crate) struct Local {
    data: PathBuf,
    cfg: torngat_agent::AgentConfig,
    /// The program's last report, and when it came.
    report: Mutex<Option<(Report, tokio::time::Instant)>>,
    /// Told when the program reported `left` and the agent wrote the node's leave: the membership
    /// loop then stops the program and empties its directory.
    left: tokio::sync::watch::Sender<bool>,
}

fn refused(code: Code, e: impl std::fmt::Display) -> Refusal {
    Refusal::new(code, e.to_string())
}

impl Local {
    pub(crate) fn new(
        data: &Path,
        cfg: torngat_agent::AgentConfig,
    ) -> (Arc<Self>, tokio::sync::watch::Receiver<bool>) {
        let (left, told) = tokio::sync::watch::channel(false);
        (
            Arc::new(Self {
                data: data.to_path_buf(),
                cfg,
                report: Mutex::new(None),
                left,
            }),
            told,
        )
    }

    /// The program's last report, if one came within [`REPORT_STALE`].
    pub(crate) fn last_report(&self) -> Option<Report> {
        self.report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|(_, at)| at.elapsed() < REPORT_STALE)
            .map(|(r, _)| r.clone())
    }

    /// What the program's last fresh report says is wrong with its copy of the store
    /// (`status.member_fault`, #141): none without a fresh report.
    fn member_fault(&self) -> Option<String> {
        self.last_report().and_then(|r| r.member_fault)
    }

    /// Forgets a report older than [`REPORT_STALE`] (the program stopped or hangs): its services,
    /// keys, guard and member fault no longer count, and the node's status no longer says it runs
    /// them.
    fn expire(&self) {
        let mut report = self
            .report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if report
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() >= REPORT_STALE)
        {
            *report = None;
            torngat_agent::inventory::set_runs_controller(false);
            torngat_agent::inventory::set_controller_keys(None);
            torngat_agent::inventory::set_member_fault(None);
        }
    }

    /// Relays in the node's status why the controller program refuses to start, from its last exit
    /// status ([`next_refusal`]): kept until a fresh report of the program, or until `node.json`
    /// has no member section. Logged when it changes, not at each look.
    async fn relay_refusal(&self, supervisor: &Supervisor) {
        let member = crate::node_config(&self.data).is_ok_and(|c| c.member.is_some());
        let fresh = self.last_report().is_some();
        // Read only when it can count (a systemctl call otherwise saved).
        let exit = if member && !fresh {
            supervisor.last_exit().await
        } else {
            None
        };
        let was = torngat_agent::inventory::controller_refusal();
        let now = next_refusal(was, fresh, member, exit);
        if now == was {
            return;
        }
        torngat_agent::inventory::set_controller_refusal(now);
        match now {
            Some(refusal) => tracing::warn!(
                refusal,
                "the controller program refuses to start: a recovery of the store \
                 (`torngatd recover-store`) was cut short on this node; stop both units and run \
                 it again (shown in the node's status)"
            ),
            None => tracing::info!("the controller program no longer refuses to start"),
        }
    }

    fn membership(&self) -> Result<Option<Membership>, Res<()>> {
        let cfg = crate::node_config(&self.data).map_err(Err)?;
        let ca_pem =
            std::fs::read(self.data.join("identity").join("ca.pem")).map_err(|e| Err(e.into()))?;
        let ca_der = torngat_pki::pem_certs(&ca_pem)
            .map_err(|e| Err(e.into()))?
            .into_iter()
            .next()
            .ok_or_else(|| Err("identity/ca.pem holds no certificate".into()))?;
        let ca =
            Certificate::try_from(torngat_pki::cert_pem(&ca_der)).map_err(|e| Err(e.into()))?;
        let member = cfg.member.as_ref().map(|m| Member {
            id: m.id,
            cluster: m.cluster.clone(),
            kind: m.kind,
            address: m.address,
            bootstrap: m.bootstrap.clone(),
        });
        Ok(Some(Membership {
            node: cfg.name.clone(),
            ca,
            end: member.is_none(),
            member,
            services: cfg.role == Role::Controller,
        }))
    }

    /// Acts on what a report says for `node.json`: the first leader named is removed once the
    /// program's store has applied its own addition; a `left` is written as the node's leave
    /// (once: a report that names it again after the section went changes nothing).
    fn take(&self, r: &Report) -> Res<()> {
        let held = crate::node_config(&self.data)?.member.map(|m| m.id);
        if let Some(id) = r.voters_known
            && held == Some(id)
        {
            member::clear_bootstrap(&self.data, id)?;
        }
        if let Some(id) = r.left
            && held == Some(id)
        {
            member::leave_as_controller(&self.data, Some(id))?;
            let _ = self.left.send(true);
        }
        Ok(())
    }
}

impl torngat_local::server::Handler for Local {
    async fn hello(&self) -> Result<Option<Membership>, Refusal> {
        self.membership()
            .or_else(|e| e.map(|()| None))
            .map_err(|e| refused(Code::Unavailable, e))
    }

    async fn peer_certificate(&self, id: u64, csr: Csr) -> Result<Chain, Refusal> {
        let (pem, got) = torngat_agent::member_certificates(&self.cfg, csr.der())
            .await
            .map_err(|e| refused(Code::Failed, e))?;
        if got != id {
            return Err(refused(
                Code::Failed,
                format!("the controller issued member certificates for member {got}, not {id}"),
            ));
        }
        Chain::try_from(pem).map_err(|e| refused(Code::Failed, e))
    }

    async fn controller_certificate(&self, csr: Csr, peer_csr: Csr) -> Result<Chain, Refusal> {
        let answer = torngat_agent::member_certificates_with(&self.cfg, peer_csr.der(), csr.der())
            .await
            .map_err(|e| refused(Code::Failed, e))?;
        if answer.controller_chain_pem.is_empty() {
            return Err(refused(
                Code::Denied,
                "the controller gave no controller certificate (an earlier release)",
            ));
        }
        Chain::try_from(answer.controller_chain_pem).map_err(|e| refused(Code::Failed, e))
    }

    async fn node_csr(&self) -> Result<NodeCsr, Refusal> {
        let key = self.cfg.key.clone();
        let der =
            torngat_agent::blocking(move || key.csr()).map_err(|e| refused(Code::Failed, e))?;
        let csr =
            Csr::try_from(torngat_pki::csr_pem(&der)).map_err(|e| refused(Code::Failed, e))?;
        let path = self.data.join("identity").join("node.pem");
        let pem = std::fs::read_to_string(&path).map_err(|e| refused(Code::Unavailable, e))?;
        let chain = Chain::try_from(pem).map_err(|e| refused(Code::Failed, e))?;
        Ok(NodeCsr { csr, chain })
    }

    async fn node_chain(&self) -> Result<Chain, Refusal> {
        let path = self.data.join("identity").join("node.pem");
        let pem = std::fs::read_to_string(&path).map_err(|e| refused(Code::Unavailable, e))?;
        Chain::try_from(pem).map_err(|e| refused(Code::Failed, e))
    }

    async fn node_certificate(&self, chain: Chain) -> Result<Outcome, Refusal> {
        let path = self.data.join("identity").join("node.pem");
        match torngat_agent::take_node_certificate(&self.cfg, &path, chain.as_str().as_bytes()) {
            Ok(true) => {
                tracing::info!("node certificate renewed by the controller program of this node");
                Ok(Outcome::Taken)
            }
            Ok(false) => Ok(Outcome::Kept),
            Err(why) => Err(refused(Code::Denied, why)),
        }
    }

    async fn report(&self, r: Report) -> Result<(), Refusal> {
        self.take(&r).map_err(|e| refused(Code::Failed, e))?;
        torngat_agent::inventory::set_runs_controller(r.services == Some(true));
        torngat_agent::inventory::set_controller_keys(r.controller_keys.clone());
        if let Some(n) = r.peer_protocol {
            torngat_agent::inventory::set_peer_protocol(n);
        }
        *self
            .report
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((r, tokio::time::Instant::now()));
        // Its replica's word (#141): relayed as it is (checked as a token when the frame was
        // read), sent at once when it changes.
        torngat_agent::inventory::set_member_fault(self.member_fault());
        Ok(())
    }
}

/// Forgets the program's report once it is stale ([`Local::expire`]), and relays the program's
/// refusal to start ([`Local::relay_refusal`]), for ever.
pub(crate) async fn expire_reports(local: Arc<Local>, supervisor: Arc<Supervisor>) {
    loop {
        tokio::time::sleep(REPORT_STALE / 6).await;
        local.expire();
        local.relay_refusal(&supervisor).await;
    }
}

/// Where the wipe of the controller's directory stands for the mark of an ended membership that
/// `node.json` holds ([`membership_report`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wiped {
    /// A wipe begun under this mark exited 0 in this run, or the mark needs none (no section and
    /// no controller's directory at the agent's start).
    Done,
    /// The last wipe begun under this mark in this run failed: the reason ([`wipe_reason`]).
    Failed(&'static str),
    /// No wipe begun under this mark ended in this run yet.
    Pending,
    /// The node runs no wipe: it has no controller's user.
    NoWipe,
}

/// What the node reports of its membership (`status.membership`, RR-2, #240), from `node.json`
/// (`cfg`) and the wipe (`wiped`): its section is `held` (whatever the mark); otherwise its mark
/// is `cleared` once the wipe is done, else `clearing` with why; neither is the empty report.
/// `None` (the field absent, as a node of an earlier release) for a `node.json` whose section or
/// mark is not of the form the status takes: a report the controller refuses would refuse the
/// node's whole status.
pub(crate) fn membership_report(cfg: &NodeConfig, wiped: Wiped) -> Option<MembershipReport> {
    use torngat_api::node::{CLEARING_NO_WIPE, CLEARING_PENDING};
    let mut r = MembershipReport::default();
    if let Some(m) = &cfg.member {
        r.held = Some(HeldMembership {
            cluster_uid: m.cluster.clone(),
            id: m.id,
            kind: m.kind.name().to_owned(),
        });
    } else if let Some(c) = &cfg.cleared_member {
        let clearing = |reason: &str| ClearingMembership {
            cluster_uid: c.cluster.clone(),
            id: c.id,
            reason: reason.to_owned(),
        };
        match wiped {
            Wiped::Done => {
                r.cleared = Some(ClearedMembership {
                    cluster_uid: c.cluster.clone(),
                    id: c.id,
                });
            }
            Wiped::Failed(reason) => r.clearing = Some(clearing(reason)),
            Wiped::Pending => r.clearing = Some(clearing(CLEARING_PENDING)),
            Wiped::NoWipe => r.clearing = Some(clearing(CLEARING_NO_WIPE)),
        }
    }
    r.validate().is_ok().then_some(r)
}

/// A mark of an ended membership, as the wipes are recorded under it: its cluster and id.
type Mark = (String, u64);

/// The membership the node reports (`status.membership`), kept current by the agent: built from
/// `node.json` as it is on disk and the wipes of this run ([`membership_report`]), and handed to
/// the node's status when it changes, which sends it at once. `cleared` is reported only once a
/// wipe (both, [`Supervisor::wipe`]) begun under the mark `node.json` holds exited 0 in this run
/// (or the node had no section and neither directory at the agent's start): a mark written after a
/// wipe is not cleared by it.
pub(crate) struct Clearing {
    data: PathBuf,
    /// Whether the node runs the wipe (it has the controller's user).
    runs_wipe: bool,
    /// The mark `node.json` held at the agent's start when it had no section and neither program's
    /// directory: no wipe is needed for it. Only that mark: a later end in this run writes a mark
    /// of its own (marks only grow in a cluster, and an end needs a section first, which a join
    /// writes after a wipe), so the same mark coming back after a join is not possible.
    no_directory: Option<Mark>,
    /// The last wipe that ended in this run: the mark under which it began, and its reason if it
    /// failed. Only the last counts: a wipe that failed after one that exited 0 under the same mark
    /// makes it `clearing` again (the directory may hold something again). While the program
    /// cannot be stopped no wipe runs, and a mark stays `pending`.
    last: Mutex<Option<(Option<Mark>, Option<&'static str>)>>,
    /// What was reported last.
    reported: Mutex<Option<MembershipReport>>,
}

impl Clearing {
    /// For `node.json` as the agent read it at its start (`cfg`), whether the controller's or the
    /// serving program's directory was there then (`directory`), and whether the node runs the wipe.
    pub(crate) fn new(data: &Path, cfg: &NodeConfig, directory: bool, runs_wipe: bool) -> Self {
        let no_directory = cfg
            .cleared_member
            .as_ref()
            .filter(|_| cfg.member.is_none() && !directory)
            .map(|c| (c.cluster.clone(), c.id));
        Self {
            data: data.to_path_buf(),
            runs_wipe,
            no_directory,
            last: Mutex::new(None),
            reported: Mutex::new(None),
        }
    }

    /// The mark `node.json` holds now (`None` too when it cannot be read).
    fn mark(&self) -> Option<Mark> {
        crate::node_config(&self.data)
            .ok()?
            .cleared_member
            .map(|c| (c.cluster, c.id))
    }

    /// Where the wipe stands for `mark`.
    fn wiped(&self, mark: &Mark) -> Wiped {
        if self.no_directory.as_ref() == Some(mark) {
            return Wiped::Done;
        }
        if !self.runs_wipe {
            return Wiped::NoWipe;
        }
        let last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*last {
            Some((Some(under), failed)) if under == mark => {
                failed.map_or(Wiped::Done, Wiped::Failed)
            }
            _ => Wiped::Pending,
        }
    }

    /// Records a wipe that ended, begun under `mark`, with `result`; then reports.
    fn ended(&self, mark: Option<Mark>, result: &Res<()>) {
        let failed = result.as_ref().err().map(|e| wipe_reason(&**e));
        *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((mark, failed));
        self.report();
    }

    /// Builds the report from `node.json` as it is now and hands it to the node's status if it
    /// changed (logged then). A `node.json` that cannot be read changes nothing.
    pub(crate) fn report(&self) {
        let cfg = match crate::node_config(&self.data) {
            Ok(cfg) => cfg,
            Err(e) => {
                // A read or parse error of `node.json`: it holds no key, code or token.
                tracing::error!(error = %e, "cannot read node.json for the membership report");
                return;
            }
        };
        let mark = cfg
            .cleared_member
            .as_ref()
            .map(|c| (c.cluster.clone(), c.id));
        let wiped = mark.as_ref().map_or(Wiped::Pending, |m| self.wiped(m));
        let now = membership_report(&cfg, wiped);
        let mut reported = self
            .reported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *reported == now {
            return;
        }
        match &now {
            None => tracing::error!(
                "node.json's member section or mark is not of its form: no membership reported"
            ),
            Some(MembershipReport {
                clearing: Some(c), ..
            }) => tracing::warn!(cluster = %c.cluster_uid, id = c.id, reason = %c.reason,
                "this node's ended membership is not cleared yet (shown in the node's status)"),
            Some(MembershipReport {
                cleared: Some(c), ..
            }) => tracing::info!(cluster = %c.cluster_uid, id = c.id,
                "this node's ended membership is cleared (shown in the node's status)"),
            Some(r) => tracing::info!(held = ?r.held, "this node's membership"),
        }
        reported.clone_from(&now);
        torngat_agent::inventory::set_membership(now);
    }

    /// What was reported last.
    #[cfg(test)]
    fn reported(&self) -> Option<MembershipReport> {
        self.reported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// The leave guard as the agent sees it: the controller program's word (its last report).
struct Reported(Arc<Local>);

/// A leave the controller program's guard holds back (or no report of it yet): tried again.
#[derive(Debug)]
struct Held(String);

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Held {}

impl member::Allows for Reported {
    fn allows(&self, id: u64, _votes: bool) -> Res<()> {
        match self.0.last_report() {
            Some(r) if r.leave_allowed == Some(id) => Ok(()),
            Some(_) => Err(Box::new(Held(format!(
                "the controller program does not allow the end of member {id} yet (it has no \
                 evidence that the membership ended: its copy of the store still holds it as a \
                 member and the leader has not refused it as removed): not acted on, tried \
                 again"
            )))),
            None => Err(Box::new(Held(format!(
                "the controller program has not reported on member {id} yet: not acted on, \
                 tried again"
            )))),
        }
    }

    fn retry_after(
        &self,
        e: &(dyn std::error::Error + Send + Sync + 'static),
        other: Duration,
    ) -> Duration {
        if e.is::<Held>() { HELD_RETRY } else { other }
    }
}

/// The agent's membership context for `cfg` (`node.json` at its start) in `data`.
pub(crate) fn ctx(data: &Path, cfg: &NodeConfig, local: &Arc<Local>) -> member::Ctx {
    let keys = local.clone();
    member::Ctx {
        data: data.to_path_buf(),
        cfg: cfg.clone(),
        ignored_addresses: Mutex::default(),
        ignored_joins: Mutex::default(),
        guard: Arc::new(Reported(local.clone())),
        // The program's word, from a fresh report only (one older than [`REPORT_STALE`] is not
        // read: the program stopped or hangs).
        keys_held: Arc::new(move || keys.last_report().is_some_and(|r| r.keys_held)),
        #[cfg(test)]
        on_loopback: false,
    }
}

/// The node's membership while the agent runs: the controller program started when `node.json`
/// has a member section; when it has none and either program's directory is there (`leftovers`: a
/// node that never was a member has none, and gets none made), the program stopped (a leave cut
/// before the agent stopped it) and both emptied of an ended membership's leftovers
/// (refused without the program's own evidence that it ended); each tried again every [`RETRY`]
/// until done, and what the controller tells it (`told`) acted on as it changes
/// ([`member::act`]). Ends with why the agent restarts after a change of membership (the program
/// restarted, or stopped and its directory emptied, first), with `None` once `stop` is set, or
/// when the program reported `left` (`left`, its leave written by the socket's handler). The
/// membership the node reports (`clearing`) is reported again after each change it makes and each
/// wipe.
pub(crate) async fn membership(
    ctx: member::Ctx,
    supervisor: &Supervisor,
    clearing: &Clearing,
    leftovers: bool,
    mut told: tokio::sync::watch::Receiver<Option<Vec<u8>>>,
    mut left: tokio::sync::watch::Receiver<bool>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Res<Option<&'static str>> {
    // What the start does with the program, until it is done.
    let mut at_start = match (ctx.cfg.member.is_some(), leftovers) {
        (true, _) => Some(false),
        (false, true) => Some(true),
        (false, false) => None,
    };
    let mut act_at: Option<tokio::time::Instant> = None;
    let mut act_logged = ActLogged::default();
    let mut listening = true;
    loop {
        if let Some(wipe) = at_start {
            let done = if wipe {
                ended(supervisor, clearing).await
            } else {
                supervisor.start().await
            };
            match done {
                Ok(()) => at_start = None,
                Err(e) => {
                    tracing::error!(error = %e,
                        "cannot start the controller program, or empty its directory and the serving \
                         program's: tried again");
                    act_at = Some(tokio::time::Instant::now() + RETRY);
                }
            }
        }
        tokio::select! {
            r = told.changed() => if r.is_err() {
                std::future::pending::<()>().await;
            },
            () = async {
                match act_at {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            } => {}
            ok = async { left.wait_for(|l| *l).await.is_ok() }, if listening => {
                if ok {
                    // Its leave (and mark) written by the socket's handler: reported before the
                    // wipe, as an end acted on here is.
                    clearing.report();
                    ended(supervisor, clearing).await?;
                    return Ok(Some("this controller's membership of the store ended: a \
                                    controller recovered alone replaced it"));
                }
                listening = false;
                continue;
            }
            () = async {
                let _ = stop.wait_for(|s| *s).await;
            } => return Ok(None),
        }
        act_at = None;
        let Some(json) = told.borrow_and_update().clone() else {
            continue;
        };
        let acted = member::act(&ctx, &json);
        let outcome = match acted {
            Ok(o) => {
                note_act_result(&mut act_logged, None, std::time::Instant::now());
                o
            }
            Err(e) => {
                if note_act_result(
                    &mut act_logged,
                    Some(&e.to_string()),
                    std::time::Instant::now(),
                ) {
                    tracing::error!(error = %e,
                        "cannot act on this node's membership: tried again");
                }
                act_at = Some(tokio::time::Instant::now() + ctx.guard.retry_after(&*e, RETRY));
                continue;
            }
        };
        if !matches!(outcome, member::Outcome::Stay) {
            clearing.report();
        }
        let why = match outcome {
            member::Outcome::Stay => continue,
            member::Outcome::Joins(m) => {
                // What an earlier membership left goes first; the section last.
                if let Err(e) = wipe(supervisor, clearing).await {
                    tracing::error!(error = %e,
                        "cannot empty the controller program's directory and the serving \
                         program's: tried again");
                    act_at = Some(tokio::time::Instant::now() + RETRY);
                    continue;
                }
                member::join(&ctx, *m)?;
                supervisor.start().await?;
                "this node became a member of the store"
            }
            member::Outcome::Moved => {
                supervisor.restart().await?;
                "this member's peer address was corrected"
            }
            member::Outcome::Promoted => {
                supervisor.restart().await?;
                "this standby became a controller member"
            }
            member::Outcome::Switched => {
                supervisor.restart().await?;
                "this node runs the controller's services from now on"
            }
            member::Outcome::Ended => {
                ended(supervisor, clearing).await?;
                "this node's membership of the store ended"
            }
        };
        return Ok(Some(why));
    }
}

/// After a membership ended on disk: the programs stopped, then their directories emptied
/// ([`wipe`]).
async fn ended(supervisor: &Supervisor, clearing: &Clearing) -> Res<()> {
    supervisor.stop().await?;
    wipe(supervisor, clearing).await
}

/// Both directories emptied ([`Supervisor::wipe`]), the wipe recorded under the mark
/// `node.json` held when it began, and the membership reported.
async fn wipe(supervisor: &Supervisor, clearing: &Clearing) -> Res<()> {
    let mark = clearing.mark();
    let result = supervisor.wipe().await;
    clearing.ended(mark, &result);
    result
}
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::member::MemberConfig;
    use torngat_api::Name;
    use torngat_api::node::{MemberAction, MemberInstruction, MemberKind, MemberLeader};

    /// A refusal to act on the membership is logged at once, then at most once a minute while its
    /// text stays the same; a changed text is logged at once; a success resets it.
    #[test]
    fn a_refusal_to_act_is_logged_at_once_then_once_a_minute() {
        let t0 = std::time::Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut last = ActLogged::default();
        assert!(
            note_act_result(&mut last, Some("held"), at(0)),
            "the first at once"
        );
        assert!(!note_act_result(&mut last, Some("held"), at(1)));
        assert!(!note_act_result(&mut last, Some("held"), at(59)));
        assert!(
            note_act_result(&mut last, Some("held"), at(60)),
            "a minute on"
        );
        assert!(!note_act_result(&mut last, Some("held"), at(61)));
        assert!(
            note_act_result(&mut last, Some("other"), at(62)),
            "a changed text at once"
        );
        assert!(!note_act_result(&mut last, Some("other"), at(63)));
        assert!(
            !note_act_result(&mut last, None, at(64)),
            "a success is not logged"
        );
        assert!(
            note_act_result(&mut last, Some("other"), at(65)),
            "the first after a success at once"
        );
    }

    /// Fix round 1 (S1-7b, spec section 7): once reported, the refusal stays until a fresh report
    /// of the program or until `node.json` has no member section; a status that tells no refusal
    /// (none known, a process started again and running, another failure) does not clear it, so it
    /// does not come and go with each restart every 2 s.
    #[test]
    fn a_refusal_is_cleared_only_by_a_fresh_report_or_the_end_of_the_membership() {
        let cut = Some(i32::from(crate::EXIT_RECOVERY_CUT_SHORT));
        let r = Some("recovery_cut_short");
        assert_eq!(next_refusal(None, false, true, cut), r);
        for other in [None, Some(0), Some(1)] {
            assert_eq!(next_refusal(r, false, true, other), r, "{other:?}");
            assert_eq!(next_refusal(None, false, true, other), None, "{other:?}");
        }
        assert_eq!(next_refusal(r, true, true, cut), None, "a fresh report");
        assert_eq!(
            next_refusal(r, false, false, cut),
            None,
            "no member section"
        );
    }

    /// Fix round 1 (S1-7b): the unit's exit status counts only while the unit waits to be started
    /// again or failed and its process exited: while a process runs, `ExecMainStatus` is that
    /// process's (0), not a refusal's end.
    #[test]
    fn the_unit_s_exit_status_counts_only_once_its_process_ended() {
        let show = |sub: &str, code: u8, status: i32| {
            format!("SubState={sub}\nExecMainCode={code}\nExecMainStatus={status}\n")
        };
        assert_eq!(ended_status(&show("auto-restart", 1, 78)), Some(78));
        assert_eq!(ended_status(&show("failed", 1, 78)), Some(78));
        assert_eq!(ended_status(&show("auto-restart-queued", 1, 78)), Some(78));
        assert_eq!(ended_status(&show("running", 1, 78)), None);
        assert_eq!(ended_status(&show("running", 0, 0)), None);
        assert_eq!(ended_status(&show("start", 1, 78)), None);
        // Killed by a signal (ExecMainCode 2): its number is not an exit status.
        assert_eq!(ended_status(&show("auto-restart", 2, 78)), None);
        assert_eq!(
            ended_status("SubState=auto-restart\nExecMainCode=1\n"),
            None
        );
        assert_eq!(ended_status(""), None);
    }

    /// Fix round 1 (S1-7b): the child form forgets the status of the process it started again, so
    /// a 78 of a process that ended is never read as the running one's. A child that exits 78 the
    /// first time and runs the next (as a program does once the recovery is finished).
    #[tokio::test]
    async fn a_child_started_again_has_no_exit_status_of_the_one_before() {
        let dir = tempfile::tempdir().unwrap();
        let mark = dir.path().join("ran");
        let script = format!(
            "if [ -e {0} ]; then exec sleep 60; else : > {0}; exit 78; fi",
            mark.display()
        );
        let process = |script: String| Process {
            exe: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), script.into()],
            state: Arc::default(),
        };
        let child = Child {
            exe: PathBuf::from("/bin/sh"),
            at: ["--data".into(), "x".into(), "--socket".into(), "y".into()],
            controller: process(script),
            serving: process("exec sleep 60".into()),
            scheduling: process("exec sleep 60".into()),
            platform: process("exec sleep 60".into()),
            tenant: process("exec sleep 60".into()),
        };
        let supervisor = Supervisor::Child(child);
        supervisor.start().await.unwrap();
        let mut seen = None;
        // At most 20 s: the child exits at once, is seen within 200 ms, started again after 2 s.
        for _ in 0..200 {
            let exit = supervisor.last_exit().await;
            if exit == Some(78) {
                seen = exit;
            }
            if seen.is_some() && exit.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(seen, Some(78), "the first exit was not seen");
        assert_eq!(
            supervisor.last_exit().await,
            None,
            "the status kept after the start"
        );
        supervisor.stop().await.unwrap();
    }

    /// #144 S2-6e: the child form gives each program its flags: the serving program the listeners,
    /// its own directory and the controller program's sockets; the controller program `--control`
    /// alone of them (where one that stood down points nodes to the leader), its directory and
    /// the agent's socket. #144 S2-8c: the scheduling program, neither listener nor directory.
    /// #571: the customers' program, its directory and the listener that is its own, which the serving
    /// program refuses.
    #[test]
    fn the_child_form_gives_each_program_its_flags() {
        let listeners = [
            "--control",
            "127.0.0.1:7443",
            "--api-tls",
            "127.0.0.1:8443",
            "--platform-api",
            "127.0.0.1:8081",
        ];
        let child = Child::new(
            "torngatd".into(),
            "/x/a-controller".into(),
            "/x/agent.sock".into(),
            listeners.map(Into::into).to_vec(),
        );
        assert_eq!(
            child.controller.args,
            [
                "controller",
                "--with-parent",
                "--seam-dir",
                "/x/a-controller.seam",
                "--control",
                "127.0.0.1:7443",
                "--data",
                "/x/a-controller",
                "--socket",
                "/x/agent.sock",
            ]
        );
        assert_eq!(
            child.serving.args,
            [
                "serve",
                "--with-parent",
                "--seam-dir",
                "/x/a-controller.seam",
                "--data",
                "/x/a-controller-serve",
                "--control",
                "127.0.0.1:7443",
                "--platform-api",
                "127.0.0.1:8081",
            ]
        );
        assert_eq!(
            child.scheduling.args,
            [
                "schedule",
                "--with-parent",
                "--seam-dir",
                "/x/a-controller.seam",
            ]
        );
        assert_eq!(
            child.platform.args,
            [
                "platform",
                "--with-parent",
                "--seam-dir",
                "/x/a-controller.seam",
                "--data",
                "/x/a-controller-platform",
            ]
        );
        assert_eq!(
            child.tenant.args,
            [
                "tenant",
                "--with-parent",
                "--seam-dir",
                "/x/a-controller.seam",
                "--data",
                "/x/a-controller-tenant",
                "--api-tls",
                "127.0.0.1:8443",
            ]
        );
    }

    /// H-o4 (#144 step 1, S1-7b): the refusal in the node's status is the controller program's
    /// word, read from its exit status alone: its own status for a recovery cut short gives
    /// `recovery_cut_short`; any other status (a success, any failure, a signal, none known)
    /// gives none.
    #[test]
    fn a_refusal_is_the_program_s_word_from_its_exit_status() {
        assert_eq!(
            refusal(Some(i32::from(crate::EXIT_RECOVERY_CUT_SHORT))),
            Some("recovery_cut_short")
        );
        for other in [
            None,
            Some(0),
            Some(1),
            Some(2),
            Some(77),
            Some(79),
            Some(203),
        ] {
            assert_eq!(refusal(other), None, "{other:?}");
        }
    }

    /// #144 step 1, S1-6: the agent's side never opens the controller's directory, nor uses the
    /// controller's crates: a scan of its code (not its tests) for their names and for the
    /// directory's paths, and of the membership functions it calls (those that write `node.json`).
    #[test]
    fn the_agent_side_names_nothing_of_the_controller() {
        let text = include_str!("agent_side.rs");
        let code: String = text
            .split("#[cfg(test)]\nmod tests")
            .next()
            .unwrap()
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for name in [
            "torngat_controller",
            "torngat_peer",
            "torngat_store",
            "torngat_keys",
            "torngat_members",
            "controller_dir",
            "store_dir",
            "member_key",
            "key_files",
            "recover::",
            "program::",
            "Standby",
            "\"pki",
            "\"store",
            "\"keys",
            "\"member",
            "recover.json",
            "/var/lib/torngat-controller",
        ] {
            assert!(!code.contains(name), "the agent's side names {name}");
        }
        let allowed = [
            "member::Allows",
            "member::Ctx",
            "member::Outcome",
            "member::act(",
            "member::join(",
            "member::clear_bootstrap(",
            "member::leave_as_controller(",
        ];
        let mut rest = code.as_str();
        while let Some(at) = rest.find("member::") {
            let used = &rest[at..];
            assert!(
                allowed.iter().any(|a| used.starts_with(a)),
                "{}",
                &used[..used.len().min(40)]
            );
            rest = &rest[at + "member::".len()..];
        }
    }

    #[test]
    fn the_controller_user_is_read_from_passwd() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      torngat-dhcp:x:998:998::/:/usr/sbin/nologin\n\
                      torngat-controller:x:997:996:Torngat controller:/var/lib/torngat-controller:/usr/sbin/nologin\n";
        assert_eq!(user_ids(passwd, CONTROLLER_USER), Some((997, 996)));
        assert_eq!(user_ids(passwd, "torngat-controllerx"), None);
        assert_eq!(
            user_ids("torngat-controller:x:a:1::/:/x\n", CONTROLLER_USER),
            None
        );
        assert_eq!(user_ids("", CONTROLLER_USER), None);
    }

    fn local(data: &Path) -> (Arc<Local>, tokio::sync::watch::Receiver<bool>) {
        let key = torngat_pki::ca::node_key().unwrap();
        Local::new(
            data,
            torngat_agent::AgentConfig {
                controller_url: "https://127.0.0.1:1".into(),
                controller_name: torngat_pki::CONTROLLER_NAME.into(),
                ca_pem: Vec::new(),
                cert_pem: Vec::new(),
                key: torngat_agent::NodeKey::File(key.serialize_pem().into_bytes()),
                cert_path: None,
                reconnect: torngat_agent::backoff::Policy::AGENT,
                member: None,
                follow: None,
            },
        )
    }

    /// The leave guard the agent acts on is the controller program's word: only a fresh report
    /// that allows this member's end lets it through; no report, a report for another id, or one
    /// past its time hold it back, tried again at the report's pace.
    #[tokio::test(start_paused = true)]
    async fn the_agent_ends_a_membership_only_when_the_program_s_fresh_report_allows_it() {
        // It calls `expire`, which reaches the agent's process-wide status.
        let _one = INVENTORY.lock().await;
        let data = tempfile::tempdir().unwrap();
        let (local, _) = local(data.path());
        let guard = Reported(local.clone());
        let held = member::Allows::allows(&guard, 2, false).unwrap_err();
        assert!(held.to_string().contains("has not reported"), "{held}");
        assert_eq!(
            member::Allows::retry_after(&guard, &*held, RETRY),
            HELD_RETRY
        );
        let other: Box<dyn std::error::Error + Send + Sync> = "another failure".into();
        assert_eq!(member::Allows::retry_after(&guard, &*other, RETRY), RETRY);
        let report = |r: Report| {
            *local.report.lock().unwrap() = Some((r, tokio::time::Instant::now()));
        };
        report(Report {
            leave_allowed: Some(3),
            ..Report::default()
        });
        assert!(member::Allows::allows(&guard, 2, false).is_err());
        report(Report {
            leave_allowed: Some(2),
            ..Report::default()
        });
        assert!(member::Allows::allows(&guard, 2, false).is_ok());
        tokio::time::advance(REPORT_STALE).await;
        assert!(member::Allows::allows(&guard, 2, false).is_err(), "stale");
        local.expire();
        assert!(local.report.lock().unwrap().is_none());
    }

    /// The tests of this binary that reach the agent's process-wide status (`inventory`) through
    /// [`Local::report`] or [`Local::expire`] hold this, one at a time: no other test of this
    /// binary calls them.
    static INVENTORY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// #141 PR 2: the member fault the node's status carries is the controller program's word,
    /// relayed from its fresh report only: a report with it sets it, one without clears it, and
    /// once the report is past its time and forgotten there is none.
    #[tokio::test(start_paused = true)]
    async fn a_report_of_the_program_sets_and_clears_the_member_fault() {
        use torngat_agent::inventory::member_fault;
        use torngat_local::server::Handler;
        let _one = INVENTORY.lock().await;
        let data = tempfile::tempdir().unwrap();
        write(data.path(), &node(None, Role::Agent));
        let (local, _) = local(data.path());
        torngat_agent::inventory::set_member_fault(None);
        let stuck = || Report {
            member_fault: Some("cannot_catch_up".into()),
            ..Report::default()
        };
        Handler::report(&*local, stuck()).await.unwrap();
        assert_eq!(member_fault().as_deref(), Some("cannot_catch_up"));
        Handler::report(&*local, Report::default()).await.unwrap();
        assert_eq!(member_fault(), None, "cleared by a report without it");
        Handler::report(&*local, stuck()).await.unwrap();
        assert_eq!(member_fault().as_deref(), Some("cannot_catch_up"));
        tokio::time::advance(REPORT_STALE / 2).await;
        local.expire();
        assert_eq!(member_fault().as_deref(), Some("cannot_catch_up"), "fresh");
        tokio::time::advance(REPORT_STALE).await;
        local.expire();
        assert_eq!(member_fault(), None, "stale");
        assert_eq!(local.member_fault(), None);
    }

    /// D1 (owner, #144): the switch to the controller's role reads `keys_held` of a fresh report
    /// only: none, one past its time, or one that gives the ids without `keys_held` say no.
    #[tokio::test(start_paused = true)]
    async fn the_switch_reads_keys_held_from_a_fresh_report_only() {
        let data = tempfile::tempdir().unwrap();
        let (local, _) = local(data.path());
        let ctx = ctx(data.path(), &node(None, Role::Agent), &local);
        assert!(!(ctx.keys_held)(), "no report");
        let report = |r: Report| {
            *local.report.lock().unwrap() = Some((r, tokio::time::Instant::now()));
        };
        report(Report {
            controller_keys: Some(torngat_api::node::ControllerKeys {
                ca_sha256: "ab".repeat(32),
                platform_key_id: "11".repeat(16),
            }),
            ..Report::default()
        });
        assert!(!(ctx.keys_held)(), "ids without keys_held");
        report(Report {
            keys_held: true,
            ..Report::default()
        });
        assert!((ctx.keys_held)());
        tokio::time::advance(REPORT_STALE).await;
        assert!(!(ctx.keys_held)(), "stale");
    }

    fn node(member: Option<MemberConfig>, role: Role) -> NodeConfig {
        NodeConfig {
            role,
            name: Name::new("s2").unwrap(),
            controller: Some("192.0.2.1:7443".into()),
            key: crate::node_key::KeyConfig::File,
            member,
            cleared_member: None,
        }
    }

    fn write(data: &Path, cfg: &NodeConfig) {
        std::fs::write(data.join("node.json"), serde_json::to_vec(cfg).unwrap()).unwrap();
    }

    fn uid() -> String {
        "11".repeat(16)
    }

    fn standby(id: u64) -> MemberConfig {
        MemberConfig {
            kind: MemberKind::NonVoting,
            address: Some("192.0.2.2:7445".parse().unwrap()),
            ..MemberConfig::controller(id, crate::member::parse_uid(&uid()).unwrap())
        }
    }

    fn told(id: u64, action: MemberAction, kind: MemberKind) -> Vec<u8> {
        let join = action == MemberAction::Join;
        serde_json::to_vec(&MemberInstruction {
            id,
            cluster_uid: uid(),
            kind,
            action,
            address: join.then(|| "192.0.2.2:7445".parse().unwrap()),
            leader: join.then(|| MemberLeader {
                id: 1,
                node: Name::new("ctl").unwrap(),
                address: "192.0.2.1:7445".parse().unwrap(),
                spki_sha256: "ab".repeat(32),
            }),
            run_controller: false,
        })
        .unwrap()
    }

    /// What the program was asked, in order, with whether `node.json` held a section then.
    #[derive(Default)]
    struct Recorded {
        data: PathBuf,
        calls: Mutex<Vec<(&'static str, bool)>>,
        /// Its first start or wipe fails.
        fail_first: std::sync::atomic::AtomicBool,
    }

    impl Recorded {
        fn failed(&self) -> Res<()> {
            if self
                .fail_first
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err("failed".into());
            }
            Ok(())
        }

        fn record(&self, what: &'static str) {
            let held = crate::node_config(&self.data).unwrap().member.is_some();
            self.calls.lock().unwrap().extend([(what, held)]);
        }
    }

    impl Program for Recorded {
        fn start(&self) -> Pending<'_> {
            self.record("start");
            Box::pin(async { self.failed() })
        }
        fn stop(&self) -> Pending<'_> {
            self.record("stop");
            Box::pin(async { Ok(()) })
        }
        fn wipe(&self) -> Pending<'_> {
            self.record("wipe");
            Box::pin(async { self.failed() })
        }
    }

    type Calls = Vec<(&'static str, bool)>;

    /// The agent's membership loop on `node.json` in `data`, told `json` (or, with `left`, the
    /// program's `left`): what it asked the program, in order, and why it ended.
    async fn run_once(
        data: &Path,
        json: Option<Vec<u8>>,
        left: bool,
    ) -> (Calls, Option<&'static str>) {
        let program = Arc::new(Recorded {
            data: data.to_path_buf(),
            ..Recorded::default()
        });
        let ctx = crate::member::tests::agent_ctx(data, Arc::new(crate::meeting::Guard::open()));
        let (tell, told) = tokio::sync::watch::channel(None);
        let (said_left, left_rx) = tokio::sync::watch::channel(false);
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let supervisor = Supervisor::Test(program.clone());
        let clearing = Clearing::new(data, &ctx.cfg, true, true);
        let run = membership(ctx, &supervisor, &clearing, true, told, left_rx, stopped);
        tokio::pin!(run);
        tokio::select! {
            r = &mut run => panic!("ended untold: {r:?}"),
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        if left {
            crate::member::leave_as_controller(data, None).unwrap();
            said_left.send_replace(true);
        } else {
            tell.send_replace(json);
        }
        let why = tokio::time::timeout(Duration::from_secs(10), run)
            .await
            .unwrap()
            .unwrap();
        let calls = program.calls.lock().unwrap().clone();
        (calls, why)
    }

    /// #144 step 1, S1-6: the agent has the controller program's directory emptied only once the
    /// program is stopped and `node.json` holds no section, and writes a new section only once the
    /// directory is emptied. S1-6b: the member key goes with every wipe (a key serves one member
    /// id), and the start stops the program before it empties the directory (L1: a leave cut
    /// before the agent stopped it).
    #[tokio::test]
    async fn the_agent_empties_the_controller_s_directory_only_with_no_section_and_the_program_stopped()
     {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        // A plain node: the program stopped and the directory emptied at the start; a join
        // empties it again before its section is written, then starts the program.
        write(d, &node(None, Role::Agent));
        let join = told(5, MemberAction::Join, MemberKind::NonVoting);
        let (calls, why) = run_once(d, Some(join), false).await;
        assert_eq!(
            calls,
            [
                ("stop", false),
                ("wipe", false),
                ("wipe", false),
                ("start", true)
            ]
        );
        assert!(why.is_some());
        assert_eq!(crate::node_config(d).unwrap().member.unwrap().id, 5);
        // A standby told to leave: started, then stopped and emptied, its section gone first.
        write(d, &node(Some(standby(5)), Role::Agent));
        let leave = told(5, MemberAction::Leave, MemberKind::NonVoting);
        let (calls, why) = run_once(d, Some(leave), false).await;
        assert_eq!(calls, [("start", true), ("stop", false), ("wipe", false)]);
        assert!(why.is_some());
        // A voter told to leave (its list names another controller).
        let voter = MemberConfig::controller(5, crate::member::parse_uid(&uid()).unwrap());
        write(d, &node(Some(voter.clone()), Role::Controller));
        crate::member::tests::list(d, &[("ctl", 1, 1)]);
        let leave = told(5, MemberAction::Leave, MemberKind::Controller);
        let (calls, _) = run_once(d, Some(leave), false).await;
        assert_eq!(calls, [("start", true), ("stop", false), ("wipe", false)]);
        assert_eq!(crate::node_config(d).unwrap().role, Role::Agent);
        // A voter that answered `left` (its leave written by the socket's handler first).
        write(d, &node(Some(voter), Role::Controller));
        let (calls, why) = run_once(d, None, true).await;
        assert_eq!(calls, [("start", true), ("stop", false), ("wipe", false)]);
        assert!(why.unwrap().contains("recovered alone"));
    }

    /// K1 and the start's retry: a plain node whose controller's directory is not there has no
    /// wipe started (its unit would make the directory); a start of the program, or a wipe (the
    /// program stopped first), that fails is tried again every [`RETRY`], not only logged.
    #[tokio::test(start_paused = true)]
    async fn the_start_wipes_only_leftovers_and_tries_again_until_done() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ctx = || crate::member::tests::agent_ctx(d, Arc::new(crate::meeting::Guard::open()));
        let calls = |p: &Recorded| p.calls.lock().unwrap().clone();
        for (section, leftovers, first) in [
            (false, false, &[][..]),
            (false, true, &[("stop", false), ("wipe", false)][..]),
            (true, false, &[("start", true)][..]),
        ] {
            let m = section.then(|| standby(5));
            write(d, &node(m, Role::Agent));
            let program = Arc::new(Recorded {
                data: d.to_path_buf(),
                fail_first: true.into(),
                ..Recorded::default()
            });
            let (_tell, told) = tokio::sync::watch::channel(None);
            let (_said_left, left) = tokio::sync::watch::channel(false);
            let (stop, stopped) = tokio::sync::watch::channel(false);
            let supervisor = Supervisor::Test(program.clone());
            let clearing = Clearing::new(d, &node(None, Role::Agent), leftovers, true);
            let run = membership(
                ctx(),
                &supervisor,
                &clearing,
                leftovers,
                told,
                left,
                stopped,
            );
            tokio::pin!(run);
            tokio::select! {
                r = &mut run => panic!("ended: {r:?}"),
                () = tokio::time::sleep(RETRY / 2) => {}
            }
            assert_eq!(calls(&program), first);
            tokio::select! {
                r = &mut run => panic!("ended: {r:?}"),
                () = tokio::time::sleep(RETRY * 2) => {}
            }
            let twice = [first, first].concat();
            assert_eq!(calls(&program), twice, "tried again once, then done");
            stop.send_replace(true);
            assert_eq!(run.await.unwrap(), None);
        }
    }

    /// What the program reports is acted on in `node.json` for the membership it names only:
    /// the first leader goes once its store has applied its own addition, and a `left` writes the
    /// controller's leave and tells the membership loop; another id changes nothing.
    #[tokio::test]
    async fn a_report_is_acted_on_for_the_section_s_membership_only() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let mut m = standby(5);
        let join = told(5, MemberAction::Join, MemberKind::NonVoting);
        m.bootstrap = serde_json::from_slice::<MemberInstruction>(&join)
            .unwrap()
            .leader;
        write(d, &node(Some(m), Role::Agent));
        let (local, mut left) = local(d);
        local
            .take(&Report {
                voters_known: Some(4),
                left: Some(4),
                ..Report::default()
            })
            .unwrap();
        let held = crate::node_config(d).unwrap().member.unwrap();
        assert!(held.bootstrap.is_some());
        assert!(!*left.borrow_and_update());
        local
            .take(&Report {
                voters_known: Some(5),
                ..Report::default()
            })
            .unwrap();
        let held = crate::node_config(d).unwrap().member.unwrap();
        assert!(held.bootstrap.is_none());
        // A controller's `left`: its leave written (its list names another controller).
        let voter = MemberConfig::controller(5, crate::member::parse_uid(&uid()).unwrap());
        write(d, &node(Some(voter), Role::Controller));
        crate::member::tests::list(d, &[("ctl", 1, 1)]);
        local
            .take(&Report {
                left: Some(5),
                ..Report::default()
            })
            .unwrap();
        let cfg = crate::node_config(d).unwrap();
        assert_eq!((cfg.role, cfg.member), (Role::Agent, None));
        assert!(*left.borrow_and_update());
    }

    /// The mark of the test's cluster at `id`.
    fn cleared(id: u64) -> Option<crate::member::Cleared> {
        Some(crate::member::Cleared {
            version: 1,
            cluster: uid(),
            id,
        })
    }

    /// `node.json` with `member` and the mark of `marked`.
    fn marked(member: Option<MemberConfig>, marked: Option<u64>) -> NodeConfig {
        NodeConfig {
            cleared_member: marked.and_then(cleared),
            ..node(member, Role::Agent)
        }
    }

    /// The report of the mark at `id`, cleared or clearing for `reason`.
    fn report_of(id: u64, reason: Option<&str>) -> Option<MembershipReport> {
        let cluster_uid = uid();
        Some(match reason {
            None => MembershipReport {
                cleared: Some(ClearedMembership { cluster_uid, id }),
                ..Default::default()
            },
            Some(r) => MembershipReport {
                clearing: Some(ClearingMembership {
                    cluster_uid,
                    id,
                    reason: r.into(),
                }),
                ..Default::default()
            },
        })
    }

    /// RR-2 (#240, spec section 4.1, Q51 a): the report is built from `node.json` and the wipe: a
    /// section is `held` with its kind (whatever the mark and the wipe); a mark is `cleared` only
    /// once the wipe is done, else `clearing` (its failure's reason, `pending`, `no_wipe`);
    /// neither is the empty report; and a section or mark the status would refuse is no report at
    /// all, never one that refuses the node's whole status.
    #[test]
    fn the_membership_report_follows_node_json_and_the_wipe() {
        let all = [
            Wiped::Done,
            Wiped::Failed("no_evidence"),
            Wiped::Pending,
            Wiped::NoWipe,
        ];
        for w in all {
            let held = membership_report(&marked(Some(standby(5)), Some(4)), w).unwrap();
            assert_eq!(
                held.held,
                Some(HeldMembership {
                    cluster_uid: uid(),
                    id: 5,
                    kind: "non_voting".into()
                })
            );
            assert_eq!((held.cleared, held.clearing), (None, None));
            assert_eq!(
                membership_report(&marked(None, None), w),
                Some(MembershipReport::default())
            );
        }
        let voter = MemberConfig::controller(5, crate::member::parse_uid(&uid()).unwrap());
        let held = membership_report(&marked(Some(voter), None), Wiped::Pending).unwrap();
        assert_eq!(held.held.unwrap().kind, "controller");
        let mark = marked(None, Some(4));
        assert_eq!(membership_report(&mark, Wiped::Done), report_of(4, None));
        for (w, reason) in [
            (Wiped::Failed("busy"), "busy"),
            (Wiped::Pending, "pending"),
            (Wiped::NoWipe, "no_wipe"),
        ] {
            assert_eq!(membership_report(&mark, w), report_of(4, Some(reason)));
        }
        let mut bad = mark.clone();
        bad.cleared_member.as_mut().unwrap().cluster = "not a uid".into();
        assert_eq!(membership_report(&bad, Wiped::Done), None);
        let mut bad = marked(Some(standby(5)), None);
        bad.member.as_mut().unwrap().id = 0;
        assert_eq!(membership_report(&bad, Wiped::Done), None);
    }

    /// A program whose wipes end with the exit statuses given, in order (0 or none: a success),
    /// recording each.
    struct Scripted {
        wipes: Mutex<std::collections::VecDeque<i32>>,
        ran: std::sync::atomic::AtomicUsize,
    }

    impl Scripted {
        fn new(wipes: &[i32]) -> Arc<Self> {
            Arc::new(Self {
                wipes: Mutex::new(wipes.iter().copied().collect()),
                ran: Default::default(),
            })
        }
    }

    impl Program for Scripted {
        fn start(&self) -> Pending<'_> {
            Box::pin(async { Ok(()) })
        }
        fn stop(&self) -> Pending<'_> {
            Box::pin(async { Ok(()) })
        }
        fn wipe(&self) -> Pending<'_> {
            self.ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let status = self.wipes.lock().unwrap().pop_front().unwrap_or(0);
            Box::pin(async move {
                if status == 0 {
                    return Ok(());
                }
                Err(Box::new(WipeFailed {
                    status: Some(status),
                    why: format!("exit {status}"),
                })
                    as Box<dyn std::error::Error + Send + Sync>)
            })
        }
    }

    /// RR-2 (#240, spec row 4, M6): `cleared` is reported only after a wipe that exited 0 in this
    /// run, begun under the mark `node.json` holds: at the start a mark is `pending` until the
    /// start's wipe ends, `clearing` with its reason while it fails (tried again), `cleared` once
    /// one exits 0. A wipe that exited 0 before the mark was written, or under another mark,
    /// clears nothing. A mark with no section and no controller's directory at the start needs no
    /// wipe; a node without the controller's user runs none.
    #[tokio::test(start_paused = true)]
    async fn cleared_is_reported_only_after_a_wipe_that_exited_0_in_this_run() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let cfg = marked(None, Some(4));
        write(d, &cfg);
        let clearing = Clearing::new(d, &cfg, true, true);
        clearing.report();
        assert_eq!(clearing.reported(), report_of(4, Some("pending")));
        let program = Scripted::new(&[i32::from(crate::EXIT_NO_EVIDENCE)]);
        let ctx = crate::member::tests::agent_ctx(d, Arc::new(crate::meeting::Guard::open()));
        let (_tell, told) = tokio::sync::watch::channel(None);
        let (_said_left, left) = tokio::sync::watch::channel(false);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let supervisor = Supervisor::Test(program.clone());
        let run = membership(ctx, &supervisor, &clearing, true, told, left, stopped);
        tokio::pin!(run);
        tokio::select! {
            r = &mut run => panic!("ended: {r:?}"),
            () = tokio::time::sleep(RETRY / 2) => {}
        }
        assert_eq!(clearing.reported(), report_of(4, Some("no_evidence")));
        tokio::select! {
            r = &mut run => panic!("ended: {r:?}"),
            () = tokio::time::sleep(RETRY * 2) => {}
        }
        assert_eq!(program.ran.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(clearing.reported(), report_of(4, None));
        stop.send_replace(true);
        assert_eq!(run.await.unwrap(), None);

        // A wipe that exited 0 with no mark, or under another mark, clears nothing of this one.
        for before in [None, Some((uid(), 3))] {
            write(d, &marked(None, None));
            let clearing = Clearing::new(d, &marked(None, None), true, true);
            clearing.ended(before, &Ok(()));
            write(d, &cfg);
            clearing.report();
            assert_eq!(clearing.reported(), report_of(4, Some("pending")));
            clearing.ended(clearing.mark(), &Ok(()));
            assert_eq!(clearing.reported(), report_of(4, None));
        }

        // No section and no controller's directory at the start: no wipe needed, cleared. Without
        // the controller's user: no wipe runs, `no_wipe` while the directory is there.
        for (directory, runs, reason) in [
            (false, true, None),
            (false, false, None),
            (true, false, Some("no_wipe")),
        ] {
            let clearing = Clearing::new(d, &cfg, directory, runs);
            clearing.report();
            assert_eq!(
                clearing.reported(),
                report_of(4, reason),
                "{directory} {runs}"
            );
        }
        // The mark written in this run on a node that had a section at its start: a wipe needed.
        let clearing = Clearing::new(d, &marked(Some(standby(4)), None), false, true);
        clearing.report();
        assert_eq!(clearing.reported(), report_of(4, Some("pending")));
    }

    /// Makes `exe` a shell script of `text`. A program of its own writes it: were it open for
    /// writing here, whatever another test starts at that moment would hold it open too until its
    /// own exec, and to run the script would fail with "text file busy" (#139).
    fn script(exe: &Path, text: &str) {
        let made = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\n%s\\n' \"$1\" >\"$0\" && chmod 700 \"$0\"",
            ])
            .arg(exe)
            .arg(text)
            .status()
            .unwrap();
        assert!(made.success(), "{made}");
    }

    /// RR-2 (#240, Q50 a): a wipe that fails is reported `clearing` with the reason its exit status
    /// gives, from the child's status (the child and External forms) as from the unit's:
    /// [`crate::EXIT_NO_EVIDENCE`], [`crate::EXIT_BUSY`] and
    /// [`crate::EXIT_RECOVERY_CUT_SHORT`] each their own, any other status or none `unknown`.
    #[tokio::test]
    async fn a_wipe_that_fails_is_reported_clearing_with_its_reason() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let cfg = marked(None, Some(4));
        write(d, &cfg);
        for (status, reason) in [
            (crate::EXIT_NO_EVIDENCE, "no_evidence"),
            (crate::EXIT_BUSY, "busy"),
            (crate::EXIT_RECOVERY_CUT_SHORT, "recovery_cut_short"),
            (1, "unknown"),
            (2, "unknown"),
        ] {
            let exe = d.join(format!("wipe-{status}"));
            script(&exe, &format!("exit {status}"));
            let supervisor = Supervisor::Child(Child::new(
                exe,
                d.join("c"),
                d.join("agent.sock"),
                Vec::new(),
            ));
            let clearing = Clearing::new(d, &cfg, true, true);
            let e = wipe(&supervisor, &clearing).await.unwrap_err();
            // The script ran: one that did not start is `unknown` too.
            let ended = e.downcast_ref::<WipeFailed>().and_then(|w| w.status);
            assert_eq!(ended, Some(i32::from(status)), "{e}");
            assert_eq!(wipe_reason(&*e), reason, "{status}: {e}");
            assert_eq!(clearing.reported(), report_of(4, Some(reason)), "{status}");
        }
        let none = WipeFailed {
            status: None,
            why: "systemctl cannot say".into(),
        };
        assert_eq!(wipe_reason(&none), "unknown");
        let other: Box<dyn std::error::Error + Send + Sync> = "not started".into();
        assert_eq!(wipe_reason(&*other), "unknown");
    }

    /// The agent's form of its programs whose executable is a script in `dir`: each command is
    /// noted in `dir/ran`, whole, and ends with the status `dir/<command>` holds (0 without).
    fn scripted_wipes(dir: &Path) -> Supervisor {
        let exe = dir.join("torngatd");
        let d = dir.display();
        script(
            &exe,
            &format!("echo \"$@\" >>{d}/ran\n[ ! -e {d}/$1 ] || exit $(cat {d}/$1)"),
        );
        let (data, socket) = (dir.join("c"), dir.join("agent.sock"));
        Supervisor::Child(Child::new(exe, data, socket, Vec::new()))
    }

    /// S6-N5 (#144 S2-6f): the serving program's directory is wiped only once the controller's
    /// wipe exited 0 (that one refuses without the program's evidence), in the directory beside
    /// the controller's; after a failure of either, the next attempt begins with the controller's
    /// again.
    #[tokio::test]
    async fn the_serving_wipe_runs_only_after_the_controller_s_wipe_exited_0() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let supervisor = scripted_wipes(d);
        let ran = || -> Vec<String> {
            let text = std::fs::read_to_string(d.join("ran")).unwrap();
            std::fs::remove_file(d.join("ran")).unwrap();
            text.lines().map(ToOwned::to_owned).collect()
        };
        let at = d.display();
        let controller_s = format!("controller-wipe --data {at}/c --socket {at}/agent.sock");
        let serving_s = format!("serve-wipe --data {at}/c-serve");
        let operators_s = format!("platform-wipe --data {at}/c-platform");
        for status in [1, i32::from(crate::EXIT_NO_EVIDENCE)] {
            std::fs::write(d.join("controller-wipe"), status.to_string()).unwrap();
            supervisor.wipe().await.unwrap_err();
            assert_eq!(ran(), [controller_s.as_str()], "{status}");
        }
        std::fs::remove_file(d.join("controller-wipe")).unwrap();
        std::fs::write(d.join("serve-wipe"), "1").unwrap();
        supervisor.wipe().await.unwrap_err();
        assert_eq!(ran(), [controller_s.as_str(), serving_s.as_str()]);
        std::fs::remove_file(d.join("serve-wipe")).unwrap();
        std::fs::create_dir(d.join("c-platform")).unwrap();
        supervisor.wipe().await.unwrap();
        assert_eq!(ran(), [controller_s, serving_s, operators_s]);
    }

    /// #571: the operators' program's directory is wiped after the serving program's and the
    /// customers' program's last, each once the wipes before it exited 0, and its failure fails the
    /// end of the membership: `clearing`, never `cleared`. Where one of these two is not there, its
    /// wipe is not run (a base image without its user could not run it, and the membership would stay
    /// `clearing` for good); one that cannot be looked at is not taken for one that is not there.
    #[tokio::test]
    async fn a_failed_wipe_of_any_program_s_directory_fails_the_leave() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let cfg = marked(None, Some(4));
        write(d, &cfg);
        let supervisor = scripted_wipes(d);
        let clearing = Clearing::new(d, &cfg, true, true);
        let ran = || -> Vec<String> {
            let text = std::fs::read_to_string(d.join("ran")).unwrap();
            std::fs::remove_file(d.join("ran")).unwrap();
            let command = |l: &str| l.split(' ').next().unwrap().to_owned();
            text.lines().map(command).collect()
        };
        let all = [
            "controller-wipe",
            "serve-wipe",
            "platform-wipe",
            "tenant-wipe",
        ];
        for own in ["c-platform", "c-tenant"] {
            std::fs::create_dir(d.join(own)).unwrap();
        }
        for (at, command) in all.iter().enumerate() {
            std::fs::write(d.join(command), "1").unwrap();
            wipe(&supervisor, &clearing).await.unwrap_err();
            assert_eq!(clearing.reported(), report_of(4, Some("unknown")));
            assert_eq!(ran(), all[..=at]);
            std::fs::remove_file(d.join(command)).unwrap();
        }
        wipe(&supervisor, &clearing).await.unwrap();
        assert_eq!(clearing.reported(), report_of(4, None));
        assert_eq!(ran(), all);
        std::fs::remove_dir(d.join("c-tenant")).unwrap();
        supervisor.wipe().await.unwrap();
        assert_eq!(ran(), all[..3]);
        std::fs::remove_dir(d.join("c-platform")).unwrap();
        wipe(&supervisor, &clearing).await.unwrap();
        assert_eq!(clearing.reported(), report_of(4, None));
        assert_eq!(
            ran(),
            all[..2],
            "a former controller on an older host image"
        );

        // Below a file, where no look-up answers "not there": every wipe is run.
        std::fs::write(d.join("file"), "").unwrap();
        let (data, socket) = (d.join("file/c"), d.join("agent.sock"));
        let child = Child::new(d.join("torngatd"), data, socket, Vec::new());
        Supervisor::Child(child).wipe().await.unwrap();
        assert_eq!(ran(), all);
    }

    /// S6-N5 (#144 S2-6f, N6 of its spec): the membership is `cleared` only once both wipes
    /// exited 0; while the serving one fails it is `clearing`, with the reason its exit status
    /// gives.
    #[tokio::test]
    async fn cleared_is_reported_only_after_both_wipes_exited_0() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let cfg = marked(None, Some(4));
        write(d, &cfg);
        let supervisor = scripted_wipes(d);
        let clearing = Clearing::new(d, &cfg, true, true);
        for (status, reason) in [(1, "unknown"), (crate::EXIT_BUSY, "busy")] {
            std::fs::write(d.join("serve-wipe"), status.to_string()).unwrap();
            wipe(&supervisor, &clearing).await.unwrap_err();
            assert_eq!(clearing.reported(), report_of(4, Some(reason)));
        }
        std::fs::remove_file(d.join("serve-wipe")).unwrap();
        std::fs::write(d.join("controller-wipe"), "77").unwrap();
        wipe(&supervisor, &clearing).await.unwrap_err();
        assert_eq!(clearing.reported(), report_of(4, Some("no_evidence")));
        std::fs::remove_file(d.join("controller-wipe")).unwrap();
        wipe(&supervisor, &clearing).await.unwrap();
        assert_eq!(clearing.reported(), report_of(4, None));
    }

    /// RR-2 (#240): a membership that ends in the agent's run is reported with its mark: the
    /// section written away with the mark of the leave's id, the program stopped, the wipe run,
    /// and `cleared` once it exited 0.
    #[tokio::test]
    async fn an_end_in_this_run_is_reported_cleared_once_its_wipe_exited_0() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let cfg = marked(Some(standby(5)), None);
        write(d, &cfg);
        let clearing = Clearing::new(d, &cfg, true, true);
        clearing.report();
        assert!(clearing.reported().unwrap().held.is_some());
        let program = Scripted::new(&[0]);
        let ctx = crate::member::tests::agent_ctx(d, Arc::new(crate::meeting::Guard::open()));
        let (tell, told) = tokio::sync::watch::channel(None);
        let (_said_left, left) = tokio::sync::watch::channel(false);
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let supervisor = Supervisor::Test(program.clone());
        tell.send_replace(Some(super::tests::told(
            6,
            MemberAction::Leave,
            MemberKind::NonVoting,
        )));
        let why = membership(ctx, &supervisor, &clearing, false, told, left, stopped)
            .await
            .unwrap();
        assert!(why.is_some());
        assert_eq!(program.ran.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(clearing.reported(), report_of(6, None));
    }

    /// RR-2 fix round 1: a failed start of the wipe's unit counts its exit status only when the
    /// unit ran in that start (a new `InvocationID`); a failed unit that the start did not run
    /// again (refused, conflicting) still shows its last run's status, which is not this
    /// attempt's: `None` then, and the reason `unknown`. So is a start whose earlier state could
    /// not be read, or a unit with no invocation.
    #[test]
    fn a_wipe_s_status_counts_only_for_a_run_of_this_start() {
        let show = |id: &str, status: i32| {
            format!("InvocationID={id}\nSubState=failed\nExecMainCode=1\nExecMainStatus={status}\n")
        };
        let (a, b) = ("aaaa1111", "bbbb2222");
        assert_eq!(
            status_of_this_start(Some(&show(a, 77)), &show(b, 75)),
            Some(75)
        );
        assert_eq!(status_of_this_start(Some(""), &show(b, 77)), Some(77));
        assert_eq!(status_of_this_start(Some(&show(a, 77)), &show(a, 77)), None);
        assert_eq!(status_of_this_start(None, &show(b, 77)), None);
        assert_eq!(
            status_of_this_start(Some(&show(a, 77)), &show("", 77)),
            None
        );
        assert_eq!(
            status_of_this_start(Some(&show(a, 77)), "SubState=failed\nExecMainCode=1\n"),
            None
        );
        // A run of this start still killed by a signal, or still running: no status.
        let killed = show(b, 9).replace("ExecMainCode=1", "ExecMainCode=2");
        assert_eq!(status_of_this_start(Some(&show(a, 77)), &killed), None);
    }

    /// RR-2 fix round 1: only the last wipe counts. Under the same mark, a wipe that failed after
    /// one that exited 0 makes the membership `clearing` again, and one that exits 0 after a
    /// failure `cleared`.
    #[test]
    fn the_last_wipe_under_a_mark_decides() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let cfg = marked(None, Some(4));
        write(d, &cfg);
        let clearing = Clearing::new(d, &cfg, true, true);
        let failed: Res<()> = Err(Box::new(WipeFailed {
            status: Some(i32::from(crate::EXIT_BUSY)),
            why: "busy".into(),
        }));
        clearing.ended(clearing.mark(), &Ok(()));
        assert_eq!(clearing.reported(), report_of(4, None));
        clearing.ended(clearing.mark(), &failed);
        assert_eq!(clearing.reported(), report_of(4, Some("busy")));
        clearing.ended(clearing.mark(), &Ok(()));
        assert_eq!(clearing.reported(), report_of(4, None));
    }
}
