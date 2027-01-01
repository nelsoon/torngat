//! The offline commands in two halves (#144 step 1, S1-7a): `new-recovery-code`, `set-admin-key`,
//! `recover-store` (and its `--show`), `member reset` (and its `--replaced`); and (S1-7b) `init`
//! and `restore`, on an empty state directory and in place.
//!
//! - The process the operator starts, as root, is the **node half** ([`node_half`]): it alone has
//!   the terminal; it holds the node's directory (`/var/lib/torngat`, its lock and `node.json`),
//!   and opens nothing under the controller's directory (a scan of its source:
//!   `the_node_half_names_nothing_of_the_controller`).
//! - What the command does in the controller's directory is done by the **controller half**
//!   ([`controller_half`], `torngatd controller-half`), as the controller's user. On a node it is
//!   a transient unit (`systemd-run --pipe`) with the controller unit's user, sandbox and
//!   `StateDirectory=` ([`HALF_UNIT`], held equal to `torngat-controller.service` by a test): no
//!   root process opens that directory, and nothing written there is root's. It has no terminal
//!   and no environment but systemd's: its three standard streams are pipes of the node half
//!   (`--pipe` hands the unit the caller's), and its standard error (its log) is copied by the
//!   node half to its own, without control characters ([`clean`]), as is all the text it shows
//!   for the half.
//! - They talk over the controller half's standard input and output ([`wire`]); every question to
//!   the operator is asked by the node half. The half ends at once when its input closes (the node
//!   half gone): as if killed, a state the commands' cut tests already cover.
//! - `init` and `restore` make the node's own key, its request and (`init`) its join token in the
//!   node half, which opens the TPM only once the half runs and the half asked for the key, after
//!   its checks: tpm2-tss opens it without close-on-exec, and a refusal before then leaves nothing
//!   of the node. The join token never crosses, only its record; the backup `restore` opens and
//!   `init`'s `--tpm-ca` certificates cross in frames ([`wire::send_blob`]). The
//!   controller half hands back the CA, the node's certificate and its member section, which the
//!   node half checks ([`check_set_up`]) before it writes `identity/` and `node.json`. One cut
//!   before that leaves a partial setup, which the next `init` or `restore` refuses, naming both
//!   directories ([`partial_setup`]).
//! - Before it starts the half, the node half refuses while any process of the controller's user
//!   runs (a scan of `/proc`: such a process could read what the half holds). A check, not a lock:
//!   a process started after it is not seen.
//!
//! Tests run both halves as processes of the test's user (`--controller-child`, refused as root),
//! the controller's directory beside the node's ([`crate::controller_dir`]), or in one process
//! (unit tests).

pub(crate) mod controller_half;
pub(crate) mod node_half;
pub(crate) mod wire;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::Res;
use crate::agent_side::CONTROLLER_USER;
use wire::{FromHalf, Incoming, Start, ToHalf};

/// The node's state directory on a node: the only one the controller half's unit pairs with.
const NODE_DATA: &str = "/var/lib/torngat";
/// The transient unit of the controller half.
pub(crate) const HALF_UNIT_NAME: &str = "torngat-controller-half";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
/// The controller half's program on a node: the installed one, whatever copy the operator ran
/// (`start` refuses another release).
const PROGRAM: &str = "/usr/bin/torngatd";

/// The controller half's unit: `torngat-controller.service`'s `[Service]` lines but those that
/// start and restart its program, its root steps that make the seam's socket directories and the
/// `ReadWritePaths=` of those directories, which only the program binds (#144 S2-6d)
/// (`its_unit_is_the_controller_unit_s_sandbox` names exactly what is left out).
pub(crate) const HALF_UNIT: &[&str] = &[
    "User=torngat-controller",
    "Group=torngat-controller",
    "StateDirectory=torngat-controller",
    "StateDirectoryMode=0700",
    "OOMScoreAdjust=-900",
    "CPUWeight=400",
    "LimitCORE=0",
    "LimitNOFILE=65536",
    "MemorySwapMax=0",
    "UMask=0077",
    "NoNewPrivileges=yes",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "PrivateDevices=yes",
    "PrivateTmp=yes",
    "PrivateIPC=yes",
    "ProtectSystem=strict",
    "ReadOnlyPaths=/run",
    "ProtectHome=yes",
    "ProtectProc=invisible",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "RestrictNamespaces=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "InaccessiblePaths=-/var/lib/torngat -/var/lib/torngat-vm -/run/torngat-vm-control -/efi -/boot -/dev/shm -/dev/mqueue",
];

/// How a controller half talks to the operator, through the node half.
pub(crate) trait Talk {
    /// A line on the operator's standard output.
    fn out(&mut self, line: &str) -> Res<()>;
    /// Text on the operator's terminal (standard error), as it is.
    fn say(&mut self, text: &str) -> Res<()>;
    /// Shows `prompt` and reads the operator's answer: never a secret.
    fn ask(&mut self, prompt: &str) -> Res<Zeroizing<String>>;
    /// The recovery code the operator types and the sealed backup, whole, the node half reads
    /// (`restore`).
    fn backup(&mut self) -> Res<(torngat_keys::RecoveryCode, Vec<u8>)>;
    /// The node's key, made by the node half (`init`, a `restore` on an empty state directory).
    fn node_key(&mut self, tpm_required: bool) -> Res<wire::KeyMade>;
    /// After a TPM key from [`Talk::node_key`]: its attestation key, which the node half sends
    /// unasked.
    fn attestation_key(&mut self) -> Res<wire::AkMade>;
    /// Sends the challenge for that attestation key; the node half's answer.
    fn challenge(&mut self, challenge: wire::AkChallenge) -> Res<wire::AkAnswer>;
    /// Has the node half check, before the confirmation, that it can make the key
    /// [`Talk::node_key`] will ask for (a `restore` on an empty state directory).
    fn check_key(&mut self, tpm_required: bool) -> Res<()>;
    /// A line for the operator's standard output, shown once the node half wrote `node.json`.
    fn later(&mut self, line: &str) -> Res<()>;
}

/// The body of a controller half run in this process (unit tests): its input, its output.
#[cfg(test)]
pub(crate) type InProcess =
    std::sync::Arc<dyn Fn(std::io::PipeReader, std::io::PipeWriter) + Send + Sync>;

/// How the node half starts its controller half.
pub(crate) enum Launch {
    /// A node: a transient unit, as the controller's user.
    Systemd,
    /// Tests (`--controller-child`, refused as root): a child process of the same user, on the
    /// controller's directory `data`.
    Child { exe: PathBuf, data: PathBuf },
    /// Unit tests: a thread of this process.
    #[cfg(test)]
    Thread(InProcess),
}

impl Launch {
    /// The form for a command run with `--data data`; `child` is `--controller-child`.
    pub(crate) fn for_node(data: &Path, child: bool) -> Res<Self> {
        Self::choose(rustix::process::geteuid().is_root(), data, child)
    }

    /// [`Launch::for_node`] for a process that is root or not.
    fn choose(root: bool, data: &Path, child: bool) -> Res<Self> {
        match (root, child) {
            (true, true) => Err("--controller-child is for tests: refused as root".into()),
            (false, true) => Ok(Self::Child {
                exe: std::env::current_exe()?,
                data: crate::controller_dir(data)?,
            }),
            (false, false) => Err(format!(
                "run this command as root: it does its work in the controller's directory as the \
                 user {CONTROLLER_USER}, which only root can start"
            )
            .into()),
            (true, false) if data != Path::new(NODE_DATA) => Err(format!(
                "--data {}: on a node the controller's directory is the one of its unit, which \
                 goes with {NODE_DATA} only",
                data.display()
            )
            .into()),
            (true, false) => Ok(Self::Systemd),
        }
    }

    /// The controller half, run in this process on the controller's directory `cdata`; `shared`:
    /// `cdata` is the node's directory too, which the node half holds (tests of one directory).
    #[cfg(test)]
    #[allow(clippy::expect_used)]
    pub(crate) fn in_process(cdata: PathBuf, shared: bool) -> Self {
        Self::Thread(std::sync::Arc::new(move |input, mut output| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("a runtime");
            let inbox = controller_half::Inbox::spawn(input, None);
            let _ = rt.block_on(controller_half::serve(&cdata, inbox, &mut output, shared));
        }))
    }

    /// Starts the controller half and sends it `start`.
    pub(crate) fn start(&self, start: Start) -> Res<Running> {
        let mut running = match self {
            Self::Systemd => {
                let passwd = std::fs::read_to_string("/etc/passwd")?;
                let uid = controller_uid(&passwd)?;
                refuse_while_running(Path::new("/proc"), uid)?;
                Running::spawn(systemd_run())?
            }
            Self::Child { exe, data } => Running::spawn(child(exe, data))?,
            #[cfg(test)]
            Self::Thread(body) => {
                let (half_in, to) = std::io::pipe()?;
                let (from, half_out) = std::io::pipe()?;
                let body = body.clone();
                Running {
                    to: Some(Box::new(to)),
                    from: Box::new(from),
                    end: End::Thread(Some(std::thread::spawn(move || body(half_in, half_out)))),
                }
            }
        };
        running.send(&ToHalf::Start(Box::new(start)))?;
        Ok(running)
    }

    /// Empties the directories of the other programs ([`Keeps::ALL`]) of the node whose state
    /// directory is `data`, once the controller half emptied the controller's (`member
    /// reset`, #144 S2-6f, #571). What was there and is gone.
    pub(crate) fn empty_programs(&self, data: &Path) -> Res<Vec<PathBuf>> {
        let mut gone = Vec::new();
        for whose in Keeps::ALL {
            gone.extend(self.empty_one(whose, data)?);
        }
        Ok(gone)
    }

    /// Empties the directory of `whose`: on a node by the unit the agent starts too, which stops
    /// that program first and runs as its user. Nothing is run when nothing is left there.
    fn empty_one(&self, whose: Keeps, data: &Path) -> Res<Vec<PathBuf>> {
        let left = whose.left(data)?;
        if left.is_empty() {
            return Ok(left);
        }
        let mut c = match self {
            Self::Systemd => {
                let mut c = std::process::Command::new("/usr/bin/systemctl");
                c.args(["start", whose.unit()]);
                c
            }
            Self::Child { exe, data } => {
                let mut c = std::process::Command::new(exe);
                c.args([whose.command(), "--data"]).arg(whose.dir(data));
                c
            }
            #[cfg(test)]
            Self::Thread(_) => {
                let cdata = crate::controller_dir(data)?;
                let dir = whose.dir(&cdata);
                match whose {
                    Keeps::Serving => crate::serve_wipe::wipe(&dir)?,
                    Keeps::Platform => crate::serve_wipe::wipe_platform(&dir)?,
                    Keeps::Tenant => crate::serve_wipe::wipe_tenant(&dir)?,
                }
                return Ok(left);
            }
        };
        let status = c.stdin(std::process::Stdio::null()).status()?;
        if !status.success() {
            return Err(not_emptied(whose, &status.to_string(), &whose.left(data)?).into());
        }
        Ok(left)
    }
}

/// The programs that keep a directory of their own beside the controller program's.
#[derive(Clone, Copy)]
enum Keeps {
    Serving,
    Platform,
    Tenant,
}

impl Keeps {
    /// In the order they are emptied in.
    const ALL: [Self; 3] = [Self::Serving, Self::Platform, Self::Tenant];

    /// As texts name it.
    fn name(self) -> &'static str {
        match self {
            Self::Serving => "serving",
            Self::Platform => "operators'",
            Self::Tenant => "customers'",
        }
    }

    /// Its directory, beside the controller program's `data`.
    fn dir(self, data: &Path) -> PathBuf {
        match self {
            Self::Serving => crate::agent_side::serving_dir(data),
            Self::Platform => crate::agent_side::platform_dir(data),
            Self::Tenant => crate::agent_side::tenant_dir(data),
        }
    }

    /// The unit that empties it.
    fn unit(self) -> &'static str {
        match self {
            Self::Serving => crate::agent_side::SERVE_WIPE_UNIT,
            Self::Platform => crate::agent_side::PLATFORM_WIPE_UNIT,
            Self::Tenant => crate::agent_side::TENANT_WIPE_UNIT,
        }
    }

    /// The command that unit runs.
    fn command(self) -> &'static str {
        match self {
            Self::Serving => "serve-wipe",
            Self::Platform => "platform-wipe",
            Self::Tenant => "tenant-wipe",
        }
    }

    /// What a membership left in its directory of the node whose state directory is `data`
    /// ([`crate::serve_wipe::left`]): looked at by name, nothing opened.
    fn left(self, data: &Path) -> Res<Vec<PathBuf>> {
        let cdata = crate::controller_dir(data)?;
        Ok(crate::serve_wipe::left(&self.dir(&cdata)))
    }
}

/// Whether a membership left something in the directory of any of the programs ([`Keeps`]) of the node
/// whose state directory is `data`.
pub(crate) fn programs_left(data: &Path) -> Res<bool> {
    for whose in Keeps::ALL {
        if !whose.left(data)?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What a reset says when the wipe of `whose` program's directory failed (`status`) with `left`
/// there still. With nothing left the reset run again would find nothing to do: the wipe failed
/// after its removals (its sync, say), and the agent's start has the wipes run again.
fn not_emptied(whose: Keeps, status: &str, left: &[PathBuf]) -> String {
    let (program, unit) = (whose.name(), whose.unit());
    if left.is_empty() {
        return format!(
            "the wipe of the {program} program's directory failed ({status}), but nothing is left \
             there and the rest of the reset is done. `journalctl -u {unit}` says why it failed; \
             start the agent, which has the wipe run again: `systemctl unmask --runtime \
             torngatd`, then `systemctl start torngatd`"
        );
    }
    let left: Vec<_> = left.iter().map(|p| p.display().to_string()).collect();
    format!(
        "the {program} program's directory is not emptied ({status}): it still holds {}. Look at \
         `journalctl -u {unit}`, then run `torngatd member reset` again",
        left.join(" and ")
    )
}

/// The uid of the controller's user in `passwd`; refused on a base image without it.
fn controller_uid(passwd: &str) -> Res<u32> {
    let (uid, _) = crate::agent_side::user_ids(passwd, CONTROLLER_USER).ok_or_else(|| {
        format!(
            "this node's base image has no user {CONTROLLER_USER}: install the node again from \
             this release's host image"
        )
    })?;
    Ok(uid)
}

/// `systemd-run`, for the controller half as a transient unit: its standard input and output the
/// pipes, its standard error this process's, waited for and unloaded once it ended.
fn systemd_run() -> std::process::Command {
    let mut c = std::process::Command::new(SYSTEMD_RUN);
    c.args([
        "--pipe",
        "--wait",
        "--quiet",
        "--collect",
        "--service-type=exec",
    ])
    .arg(format!("--unit={HALF_UNIT_NAME}"));
    for line in HALF_UNIT {
        c.arg("--property").arg(line);
    }
    c.args(["--", PROGRAM, "controller-half"]);
    c
}

/// The controller half as a child process (tests): this executable, on the controller's
/// directory `data`, with no environment but the library path and the log filter.
fn child(exe: &Path, data: &Path) -> std::process::Command {
    let mut c = std::process::Command::new(exe);
    c.args(["controller-half", "--data"]).arg(data).env_clear();
    for kept in ["LD_LIBRARY_PATH", "RUST_LOG"] {
        if let Some(v) = std::env::var_os(kept) {
            c.env(kept, v);
        }
    }
    c
}

/// The processes of the user `uid` under `proc` (`/proc`): their pids, in order. A process that
/// ends while it is read is left out.
fn processes_of(proc: &Path, uid: u32) -> Res<Vec<u32>> {
    let entries = std::fs::read_dir(proc).map_err(|e| format!("{}: {e}", proc.display()))?;
    let mut found = Vec::new();
    for e in entries.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(status) = std::fs::read_to_string(e.path().join("status")) else {
            continue;
        };
        let ids = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .unwrap_or_default();
        if ids
            .split_whitespace()
            .any(|id| id.parse::<u32>().is_ok_and(|id| id == uid))
        {
            found.push(pid);
        }
    }
    found.sort_unstable();
    Ok(found)
}

/// Refuses while a process of the controller's user `uid` runs (under `proc`).
fn refuse_while_running(proc: &Path, uid: u32) -> Res<()> {
    let pids = processes_of(proc, uid)?;
    if pids.is_empty() {
        return Ok(());
    }
    let pids: Vec<String> = pids.iter().map(u32::to_string).collect();
    Err(format!(
        "processes of the user {CONTROLLER_USER} run (pid {}): stop both units first (`systemctl \
         stop torngatd torngat-controller`) and end any other process of that user",
        pids.join(", ")
    )
    .into())
}

/// `text` from the controller half, as the node half shows it: without control characters but
/// the newline and the tab, so that nothing the half writes moves the cursor, sets the terminal's
/// title or sends it a sequence that answers back.
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

/// What the node half of `init` or `restore` says of a state directory `data` that holds what an
/// interrupted setup left: the two directories to remove, the node's and the controller's (owner's
/// decision S7-8 a). Named only: the node half opens nothing in the controller's.
pub(crate) fn partial_setup(data: &Path) -> Res<String> {
    Ok(format!(
        "{} holds a partial setup (of an `init` or a `restore` cut short): remove it and {} to \
         start over",
        data.display(),
        crate::controller_dir(data)?.display()
    ))
}

/// The certificates of a set-up, as [`check_set_up`] checked them (DER).
#[derive(Debug)]
pub(crate) struct Checked {
    /// The cluster CA's certificate.
    pub ca: Vec<u8>,
    /// The node's certificate, then the CA's if the chain holds it (none in place).
    pub chain: Option<Vec<Vec<u8>>>,
}

impl Checked {
    /// `identity/ca.pem`, made again from the checked certificate (never the half's text).
    pub(crate) fn ca_pem(&self) -> String {
        torngat_pki::cert_pem(&self.ca)
    }

    /// `identity/node.pem`, made again from the checked chain.
    pub(crate) fn chain_pem(&self) -> Option<String> {
        self.chain
            .as_ref()
            .map(|c| c.iter().map(|der| torngat_pki::cert_pem(der)).collect())
    }
}

/// What the node half of `init` or `restore` takes from its controller half's `set_up` before it
/// writes anything: the CA's certificate, exactly one (in place, `own_ca`, the node's
/// `identity/ca.pem`, must be that one) and, when one was made, the node's certificate chain, the
/// node's certificate and at most the CA's after it, whose leaf must be for the node's own key
/// (`spki`, the SHA-256 of its public key), carry the name `name` and be signed by that CA. The
/// certificates as checked, to be written made again from their DER.
///
/// The name is read with `torngat_controller::identity::node_name`, a parse of the certificate
/// alone (it opens nothing): the node half's scan (`the_node_half_names_nothing_of_the_controller`)
/// covers `node_half.rs`, not this module, and `torngat_pki` has no such parse.
pub(crate) fn check_set_up(
    set_up: &wire::SetUp,
    name: &torngat_api::Name,
    spki: Option<&str>,
    own_ca: Option<&str>,
) -> Res<Checked> {
    let refused = |what: &str| -> Res<Checked> {
        Err(format!("the controller half handed back {what}: refused, nothing written").into())
    };
    let certs = |pem: &str| torngat_pki::pem_certs(pem.as_bytes()).unwrap_or_default();
    let ca = match <[Vec<u8>; 1]>::try_from(certs(&set_up.ca_pem)) {
        Ok([ca]) => ca,
        Err(_) => return refused("no CA certificate, or more than one"),
    };
    if own_ca.is_some_and(|own| certs(own).first() != Some(&ca)) {
        return refused("another CA than this node's");
    }
    if set_up.name != *name {
        return refused("another node's name");
    }
    if set_up.member.kind != torngat_api::node::MemberKind::Controller
        || crate::member::parse_uid(&set_up.member.cluster).is_none()
    {
        return refused("a member section that is not a controller's");
    }
    let chain = match (&set_up.chain_pem, spki) {
        (None, None) => None,
        (Some(chain), Some(spki)) => {
            let chain = certs(chain);
            let leaf = match chain.as_slice() {
                [leaf] => leaf,
                [leaf, then] if *then == ca => leaf,
                [] => return refused("no node certificate"),
                _ => return refused("a chain that is not the node's certificate and the CA's"),
            };
            if !torngat_pki::spki_sha256(leaf).is_ok_and(|s| torngat_pki::digest_eq(&s, spki)) {
                return refused("a node certificate for another key");
            }
            if torngat_controller::identity::node_name(leaf).ok().as_ref() != Some(name) {
                return refused("a node certificate for another name");
            }
            if !torngat_pki::issued_by(leaf, &ca) {
                return refused("a node certificate the CA did not sign");
            }
            Some(chain)
        }
        _ => return refused("a node certificate where none was asked, or none where one was"),
    };
    Ok(Checked { ca, chain })
}

/// The most of the controller half's standard error [`copy_clean`] holds at once: a longer line
/// is copied in parts.
const COPY_CHUNK: u64 = 64 * 1024;

/// Copies the controller half's standard error (`from`, a pipe) to `to`, line by line (at most
/// [`COPY_CHUNK`] at a time: a half that writes without newlines does not grow this process),
/// [`clean`]ed, until it closes.
fn copy_clean(from: impl Read, mut to: impl Write) {
    let mut from = std::io::BufReader::new(from);
    let mut line = Vec::new();
    loop {
        line.clear();
        match std::io::BufRead::read_until(&mut (&mut from).take(COPY_CHUNK), b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                let _ = to.write_all(clean(&String::from_utf8_lossy(&line)).as_bytes());
                let _ = to.flush();
            }
        }
    }
}

/// The most frames read after a half's input closed, looking for its refusal.
const MAX_FRAMES_AFTER_END: usize = 64;

/// How a started controller half ends.
enum End {
    /// A process, and the thread that copies its standard error.
    Process(std::process::Child, Option<std::thread::JoinHandle<()>>),
    #[cfg(test)]
    Thread(Option<std::thread::JoinHandle<()>>),
}

/// A controller half that runs: its input, its output, its end. Dropped, its input is closed (it
/// ends at once) and it is waited for.
pub(crate) struct Running {
    to: Option<Box<dyn Write + Send>>,
    from: Box<dyn Read + Send>,
    end: End,
}

impl Running {
    /// Starts `c` with three pipes: its standard error is never the operator's terminal, only
    /// copied to it, [`clean`]ed (`copy_clean`).
    fn spawn(mut c: std::process::Command) -> Res<Self> {
        let mut p = c
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start the controller half ({e})"))?;
        let (Some(to), Some(from), Some(said)) = (p.stdin.take(), p.stdout.take(), p.stderr.take())
        else {
            return Err("the controller half has no pipes".into());
        };
        let copier = std::thread::spawn(move || copy_clean(said, std::io::stderr()));
        Ok(Self {
            to: Some(Box::new(to)),
            from: Box::new(from),
            end: End::Process(p, Some(copier)),
        })
    }

    /// Sends `m`; when the half is gone, why.
    pub(crate) fn send(&mut self, m: &ToHalf) -> Res<()> {
        self.put(|to| wire::send(to, m))
    }

    /// Sends the recovery code typed for `restore`, in its own frame.
    pub(crate) fn send_code(&mut self, code: &torngat_keys::RecoveryCode) -> Res<()> {
        self.put(|to| wire::send_code(to, code))
    }

    /// Sends the sealed backup `restore` opens.
    pub(crate) fn send_blob(&mut self, bytes: &[u8]) -> Res<()> {
        self.put(|to| wire::send_blob(to, bytes))
    }

    /// Writes to the half with `write`; when the half is gone, why: its refusal if it sent one
    /// (a half that refuses ends, and its input with it, while it may still be sent a backup).
    fn put(&mut self, write: impl FnOnce(&mut Box<dyn Write + Send>) -> Res<()>) -> Res<()> {
        let sent = match self.to.as_mut() {
            Some(to) => write(to),
            None => Err("closed".into()),
        };
        sent.map_err(|_| {
            self.to = None;
            // The frames it sent before it ended (its input closed: it no longer waits for any).
            for _ in 0..MAX_FRAMES_AFTER_END {
                match wire::read::<FromHalf>(&mut self.from) {
                    Ok(Some(Incoming::Message(FromHalf::Refused { text }))) => {
                        self.wait();
                        return clean(&text).into();
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            self.gone()
        })
    }

    /// The next frame; when the half is gone without a word, why.
    pub(crate) fn read(&mut self) -> Res<Incoming<FromHalf>> {
        match wire::read(&mut self.from) {
            Ok(Some(f)) => Ok(f),
            Ok(None) => Err(self.gone()),
            Err(e) => Err(format!("the controller half: {e}").into()),
        }
    }

    /// Closes its input and waits for its end: its exit status, as text.
    fn wait(&mut self) -> String {
        self.to = None;
        match &mut self.end {
            End::Process(p, copier) => {
                let status = match p.wait() {
                    Ok(s) => s.to_string(),
                    Err(e) => e.to_string(),
                };
                // Everything it wrote is shown before what this half says next.
                if let Some(c) = copier.take() {
                    let _ = c.join();
                }
                status
            }
            #[cfg(test)]
            End::Thread(t) => {
                if let Some(t) = t.take() {
                    let _ = t.join();
                }
                "ended".into()
            }
        }
    }

    /// Why a half that said nothing more is gone.
    fn gone(&mut self) -> Box<dyn std::error::Error + Send + Sync> {
        format!(
            "the controller half ended without an answer ({}): its messages, if any, are above",
            self.wait()
        )
        .into()
    }

    /// Waits for its end, once it answered.
    pub(crate) fn finish(mut self) {
        self.wait();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.wait();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// The controller half's unit has the controller unit's user, directory and sandbox: every
    /// `[Service]` line of `torngat-controller.service` but those that start and restart the
    /// program, and nothing else. Since #144 S2-6d two more kinds of line are left out, as the
    /// program's and not the sandbox's: a root step that makes a directory
    /// (`ExecStartPre=+/usr/bin/install -d ...`, the seam's socket directories), and a
    /// `ReadWritePaths=` naming at least one path and only paths under `/run/torngat-controller/`,
    /// each with or without `-` (the half binds no socket). Every other `ExecStartPre=` line and
    /// every other `ReadWritePaths=` line, an empty one (a reset of the list) among them, is still
    /// compared; `ReadOnlyPaths=/run` is the half's too.
    #[test]
    fn its_unit_is_the_controller_unit_s_sandbox() {
        let unit = include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller.service"
        );
        let service: Vec<&str> = unit
            .split("[Service]")
            .nth(1)
            .unwrap()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter(|l| {
                !["ExecStart=", "Restart=", "RestartSec=", "TimeoutStopSec="]
                    .iter()
                    .any(|k| l.starts_with(k))
            })
            .filter(|l| {
                let step = l.strip_prefix("ExecStartPre=");
                let step = step.map(|c| c.strip_prefix('-').unwrap_or(c));
                !step.is_some_and(|c| c.starts_with("+/usr/bin/install -d "))
            })
            .filter(|l| {
                l.strip_prefix("ReadWritePaths=").is_none_or(|paths| {
                    paths.trim().is_empty()
                        || !paths.split_whitespace().all(|p| {
                            p.strip_prefix('-')
                                .unwrap_or(p)
                                .starts_with("/run/torngat-controller/")
                        })
                })
            })
            .collect();
        assert_eq!(service, HALF_UNIT);
        let args: Vec<String> = systemd_run()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for line in HALF_UNIT {
            let at = args.iter().position(|a| a == line).unwrap();
            assert_eq!(args[at - 1], "--property");
        }
        assert!(args.contains(&"--pipe".to_owned()) && args.contains(&"--wait".to_owned()));
        assert_eq!(args[args.len() - 3..], ["--", PROGRAM, "controller-half"]);
    }

    /// The controller half gets a fixed argument list and no environment but the library path and
    /// the log filter: nothing secret can be there.
    #[test]
    fn the_half_s_arguments_and_environment_are_fixed() {
        let c = child(Path::new("/x/torngatd"), Path::new("/x/torngat-controller"));
        let args: Vec<&std::ffi::OsStr> = c.get_args().collect();
        assert_eq!(args, ["controller-half", "--data", "/x/torngat-controller"]);
        for (k, _) in c.get_envs() {
            assert!(k == "LD_LIBRARY_PATH" || k == "RUST_LOG", "{k:?}");
        }
    }

    /// The form: the transient unit as root on the node's directory only; the child form only
    /// when asked and never as root; nothing as another user.
    #[test]
    fn the_half_runs_as_its_unit_as_root_and_as_a_child_in_tests_only() {
        let node = Path::new(NODE_DATA);
        assert!(matches!(
            Launch::choose(true, node, false),
            Ok(Launch::Systemd)
        ));
        let e = Launch::choose(true, node, true).err().unwrap().to_string();
        assert!(e.contains("refused as root"), "{e}");
        let e = Launch::choose(true, Path::new("/tmp/n"), false)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains(NODE_DATA), "{e}");
        assert!(Launch::choose(false, node, false).is_err());
        let Ok(Launch::Child { data, .. }) = Launch::choose(false, Path::new("/tmp/n"), true)
        else {
            panic!("not the child form");
        };
        assert_eq!(data, Path::new("/tmp/n-controller"));
    }

    /// What the half writes on its standard error, and the text the node half shows for it, lose
    /// their control characters (escape sequences, carriage returns, bells) but newlines and tabs.
    #[test]
    fn what_the_half_shows_has_no_control_characters() {
        let said = "a\u{1b}]0;title\u{7}b\r\tc\u{9b}2J\n\u{1b}[31mred\n";
        assert_eq!(clean(said), "a]0;titleb\tc2J\n[31mred\n");
        let mut copied = Vec::new();
        copy_clean(said.as_bytes(), &mut copied);
        assert_eq!(String::from_utf8(copied).unwrap(), clean(said));
    }

    /// A half that writes on its standard error without a newline is copied in parts of at most
    /// [`COPY_CHUNK`]: the node half never holds more of it, and nothing is lost.
    #[test]
    fn a_line_without_end_is_copied_in_bounded_parts() {
        struct Writes(Vec<usize>);
        impl Write for Writes {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.push(b.len());
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let endless = vec![b'a'; 3 * COPY_CHUNK as usize + 5];
        let mut writes = Writes(Vec::new());
        copy_clean(endless.as_slice(), &mut writes);
        assert!(
            writes.0.iter().all(|n| *n as u64 <= COPY_CHUNK),
            "{:?}",
            writes.0
        );
        assert_eq!(writes.0.iter().sum::<usize>(), endless.len());
    }

    /// V3: a base image without the controller's user is refused, naming the host image.
    #[test]
    fn a_base_image_without_the_controller_s_user_is_refused() {
        let e = controller_uid("root:x:0:0:root:/root:/bin/bash\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("host image"), "{e}");
        assert_eq!(
            controller_uid("torngat-controller:x:997:996::/:/usr/sbin/nologin\n").unwrap(),
            997
        );
    }

    /// #144 S2-6f: a serving wipe that failed with something left names it and has the reset run
    /// again; one that failed with nothing left does neither (that reset would find nothing to
    /// do), and has the agent started.
    #[test]
    fn a_failed_serving_wipe_says_what_to_do_next() {
        let again = "run `torngatd member reset` again";
        let start = "`systemctl start torngatd`";
        let left = not_emptied(
            Keeps::Serving,
            "exit status: 1",
            &["/s/tls".into(), "/s/uploads".into()],
        );
        assert!(left.contains("/s/tls and /s/uploads"), "{left}");
        assert!(left.contains(again) && !left.contains(start), "{left}");
        let empty = not_emptied(Keeps::Serving, "exit status: 1", &[]);
        assert!(empty.contains("nothing is left there"), "{empty}");
        assert!(empty.contains(start) && !empty.contains(again), "{empty}");
        assert!(!empty.contains("still holds"), "{empty}");
    }

    /// R-o2: while any process of the controller's user runs (its real, effective, saved or file
    /// system uid), the half is not started and the pids are named; other users' processes and
    /// entries that are not processes do not count.
    #[test]
    fn the_node_half_refuses_while_the_controller_s_user_runs_anything() {
        let proc = tempfile::tempdir().unwrap();
        let p = proc.path();
        let task = |pid: &str, uid: &str| {
            std::fs::create_dir_all(p.join(pid)).unwrap();
            std::fs::write(
                p.join(pid).join("status"),
                format!("Name:\tx\nUid:\t{uid}\nGid:\t0\t0\t0\t0\n"),
            )
            .unwrap();
        };
        task("1", "0\t0\t0\t0");
        task("self", "997\t997\t997\t997");
        std::fs::create_dir_all(p.join("77")).unwrap();
        assert!(refuse_while_running(p, 997).is_ok());
        task("812", "0\t997\t0\t0");
        task("40", "997\t997\t997\t997");
        assert_eq!(processes_of(p, 997).unwrap(), [40, 812]);
        let e = refuse_while_running(p, 997).unwrap_err().to_string();
        assert!(
            e.contains("pid 40, 812") && e.contains("torngat-controller"),
            "{e}"
        );
    }
}
