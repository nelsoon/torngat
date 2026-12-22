//! The three programs of a member node as processes, the controller program and its serving
//! program not the agent's children (`torngatd run --controller-external`: the test starts and
//! stops them, as systemd does), #144 step 1, S1-6, and S2-6e: what the death or restart of one
//! does to the others (spec section 8, C1, C2, R-a; the serving program's E1, E4, E9, E11, N3),
//! and a switch to the controller's role whose restart of the program was cut short (P2).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static KEY: std::sync::LazyLock<(String, String)> = std::sync::LazyLock::new(common::admin_key);

/// A port kept bound by this test binary until it exits (see `common::free`).
fn free() -> String {
    common::free().to_string()
}

/// A first controller set up by `init` in `dir/a`.
fn init(dir: &Path) -> PathBuf {
    let a = dir.join("a");
    let out = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args([
            "init",
            "--controller-child",
            "--admin-key",
            &KEY.1,
            "--name",
            "n1",
        ])
        .args([
            "--tpm",
            "optional",
            "--tpm-device",
            "none",
            "--allow-unsealed-root",
        ])
        .args(common::PEER_ADDRESS)
        .arg("--data")
        .arg(&a)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    a
}

/// A process stopped as systemd does when dropped, and what it wrote on its standard error
/// (read as it comes: a full pipe would hold the process).
struct Running(Child, std::sync::Arc<std::sync::Mutex<String>>);

impl Drop for Running {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

impl Running {
    fn new(mut child: Child) -> Self {
        let said = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        if let Some(mut e) = child.stderr.take() {
            let said = said.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = e.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    said.lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            });
        }
        Self(child, said)
    }

    /// Killed at once (`SIGKILL`): a crash.
    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }

    fn running(&mut self) -> bool {
        self.0.try_wait().unwrap().is_none()
    }

    /// Asks it to stop, as systemd does.
    fn term(&self) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.0.id()).unwrap()).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    }

    /// Its exit, within `within`.
    fn exit_within(&mut self, within: Duration) -> std::process::ExitStatus {
        let end = Instant::now() + within;
        loop {
            if let Some(s) = self.0.try_wait().unwrap() {
                return s;
            }
            assert!(Instant::now() < end, "still running");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn stderr(&self) -> String {
        self.1.lock().unwrap().clone()
    }
}

/// The serving program as its unit runs it (`Restart=on-failure`, here after half a second):
/// started again each time it ends, until dropped.
struct Serving {
    now: Arc<Mutex<Running>>,
    /// What the processes before the present one said.
    before: Arc<Mutex<String>>,
    stop: Arc<AtomicBool>,
    unit: Option<std::thread::JoinHandle<()>>,
}

impl Serving {
    fn new(start: impl Fn() -> Running + Send + 'static) -> Self {
        let now = Arc::new(Mutex::new(start()));
        let before = Arc::<Mutex<String>>::default();
        let stop = Arc::<AtomicBool>::default();
        let unit = {
            let (now, before, stop) = (now.clone(), before.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(SeqCst) {
                    std::thread::sleep(Duration::from_millis(50));
                    if now.lock().unwrap().running() {
                        continue;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                    let mut now = now.lock().unwrap();
                    before.lock().unwrap().push_str(&now.stderr());
                    *now = start();
                }
            })
        };
        Self {
            now,
            before,
            stop,
            unit: Some(unit),
        }
    }

    /// The present process.
    fn pid(&self) -> u32 {
        self.now.lock().unwrap().0.id()
    }

    /// The present process killed (`SIGKILL`): its unit starts another.
    fn kill(&self) {
        self.now.lock().unwrap().0.kill().unwrap();
    }

    /// What its processes said, the first to the present one.
    fn stderr(&self) -> String {
        self.before.lock().unwrap().clone() + &self.now.lock().unwrap().stderr()
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.stop.store(true, SeqCst);
        if let Some(unit) = self.unit.take() {
            let _ = unit.join();
        }
    }
}

/// The controller program with its serving program: systemd starts the second after the first and
/// stops it before.
struct Program {
    serving: Serving,
    controller: Running,
}

impl std::ops::Deref for Program {
    type Target = Running;
    fn deref(&self) -> &Running {
        &self.controller
    }
}

impl std::ops::DerefMut for Program {
    fn deref_mut(&mut self) -> &mut Running {
        &mut self.controller
    }
}

impl Program {
    /// The controller program killed at once (`SIGKILL`), and its serving program stopped.
    fn kill(self) {
        self.controller.kill();
    }
}

/// Where the programs of node `a` listen.
#[derive(Clone)]
struct Node {
    a: PathBuf,
    control: String,
    api: String,
    api_tls: String,
    join: String,
}

impl Node {
    fn new(a: PathBuf) -> Self {
        Self {
            a,
            control: free(),
            api: free(),
            api_tls: free(),
            join: free(),
        }
    }

    fn socket(&self) -> PathBuf {
        self.a.with_extension("run").join("agent.sock")
    }

    /// The agent, which leaves the controller program to the test.
    fn agent(&self) -> Running {
        Running::new(
            Command::new(env!("CARGO_BIN_EXE_torngatd"))
                .args(["run", "--controller-external", "--control", &self.control])
                .arg("--data")
                .arg(&self.a)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    /// The controller program with its serving program, as its unit starts them.
    fn program(&self) -> Program {
        let controller = self.controller();
        Program {
            serving: self.serving(),
            controller,
        }
    }

    /// Where the test form's seam sockets are (#144 S2-6d), as the agent's child form places them.
    fn seam(&self) -> PathBuf {
        common::ctl(&self.a).with_extension("seam")
    }

    /// The controller program alone.
    fn controller(&self) -> Running {
        Running::new(
            Command::new(env!("CARGO_BIN_EXE_torngatd"))
                .args(["controller", "--control", &self.control])
                .arg("--data")
                .arg(common::ctl(&self.a))
                .arg("--socket")
                .arg(self.socket())
                .arg("--seam-dir")
                .arg(self.seam())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    /// The serving program, as its unit runs it.
    fn serving(&self) -> Serving {
        let n = self.clone();
        Serving::new(move || n.serve())
    }

    /// One process of the serving program.
    fn serve(&self) -> Running {
        Running::new(
            Command::new(env!("CARGO_BIN_EXE_torngatd"))
                .args(["serve", "--control", &self.control, "--join", &self.join])
                .args(["--api", &self.api, "--api-tls", &self.api_tls])
                .arg("--data")
                .arg(common::serving(&self.a))
                .arg("--seam-dir")
                .arg(self.seam())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    /// Waits for `agent`'s socket to be there.
    fn wait_socket(&self, agent: &mut Running) {
        let end = Instant::now() + Duration::from_secs(30);
        while std::os::unix::net::UnixStream::connect(self.socket()).is_err() {
            assert!(agent.running(), "the agent ended: {}", agent.stderr());
            assert!(Instant::now() < end, "the agent's socket never came up");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn api_up(&self) -> bool {
        TcpStream::connect(&self.api_tls).is_ok()
    }

    /// Whether one of the serving program's four listeners accepts.
    fn serves(&self) -> bool {
        [&self.api, &self.api_tls, &self.control, &self.join]
            .iter()
            .any(|a| TcpStream::connect(a).is_ok())
    }

    /// The node `n1` as the API gives it.
    fn record(&self) -> serde_json::Value {
        let ca = std::fs::read(self.a.join("identity/ca.pem")).unwrap();
        let request = "GET /v1/platform/nodes/n1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        let got = common::exchange(&self.api, &ca, Some(&KEY.0), request.as_bytes());
        let body = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        serde_json::from_slice(&got[body..]).unwrap_or_default()
    }

    /// Waits up to a minute until the node's record says `what`.
    fn until(&self, what: &str, says: impl Fn(&serde_json::Value) -> bool) {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let record = self.record();
            if says(&record) {
                return;
            }
            assert!(Instant::now() < end, "never {what}: {record}");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Waits for the API's network listener: the controller's services run.
    fn wait_api(&self, program: &mut Running) {
        let end = Instant::now() + Duration::from_secs(60);
        while !self.api_up() {
            assert!(program.running(), "the program ended: {}", program.stderr());
            assert!(Instant::now() < end, "the API never came up");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn set_role(&self, role: &str) {
        let path = self.a.join("node.json");
        let mut cfg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        cfg["role"] = role.into();
        // A node of the agent's role reaches its controller at an address of its own.
        cfg["controller"] = self.control.as_str().into();
        std::fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    }
}

/// Longer than the program's report pace (10 s), so that it has asked the agent at least once.
const A_REPORT: Duration = Duration::from_secs(15);

/// C2 and R-a: the agent killed on a voter changes nothing for the controller program (it keeps
/// its store and serves its API without the agent), and the agent started again finds it as it
/// was: the program asks again with the same membership and goes on.
#[test]
fn the_agent_dying_changes_nothing_for_the_controller_program() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    agent.kill();
    std::thread::sleep(A_REPORT);
    assert!(program.running(), "{}", program.stderr());
    assert!(n.api_up(), "the API stopped with the agent");
    let mut _agent = n.agent();
    n.wait_socket(&mut _agent);
    std::thread::sleep(A_REPORT);
    assert!(program.running(), "{}", program.stderr());
    assert!(n.api_up());
}

/// #144 S2-6d: the controller program stopped as its unit stops it (`SIGTERM`) ends with status 0
/// and leaves neither of the seam's two sockets: each server removes its own file when it stops.
#[test]
fn a_controller_program_stopped_removes_its_two_seam_sockets() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    let seam = common::ctl(&n.a).with_extension("seam");
    let sockets = ["serve", "schedule"].map(|d| seam.join(d).join("seam.sock"));
    for s in &sockets {
        assert!(s.exists(), "{} not bound", s.display());
    }
    let pid = rustix::process::Pid::from_raw(i32::try_from(program.0.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let status = program.exit_within(Duration::from_secs(60));
    assert!(status.success(), "{status}: {}", program.stderr());
    for s in &sockets {
        assert!(!s.exists(), "{} left after the stop", s.display());
    }
    assert!(agent.running(), "{}", agent.stderr());
}

/// E11, S6-N3 (#144 S2-6e): the serving program started with no controller program waits: no port,
/// and no file in its directory (its lock is on the directory itself); so it does while the socket
/// is there and answers nothing yet. Once its controller program runs, it serves.
#[test]
fn a_serving_program_without_its_controller_program_opens_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut serving = n.serve();
    let files = || -> Vec<String> {
        std::fs::read_dir(common::serving(&n.a))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    };
    let waits = |serving: &mut Running, why: &str| {
        let end = Instant::now() + Duration::from_secs(4);
        while Instant::now() < end {
            assert!(!n.serves(), "{why}: a listener");
            assert!(serving.running(), "{why}: {}", serving.stderr());
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(files(), [""; 0], "{why}");
        let said = serving.stderr();
        assert!(
            said.contains("waiting for the controller program"),
            "{said}"
        );
    };
    waits(&mut serving, "no socket");
    // A socket whose server does not answer.
    let stalled = n.seam().join("serve");
    std::fs::create_dir_all(&stalled).unwrap();
    let silent = std::os::unix::net::UnixListener::bind(stalled.join("seam.sock")).unwrap();
    waits(&mut serving, "a silent socket");
    drop(silent);
    std::fs::remove_dir_all(n.seam()).unwrap();
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    n.wait_api(&mut serving);
    assert!(common::serving(&n.a).join("tls/api.key").exists());
}

/// The term of the store of `n`, once `program` is stopped as systemd stops both units.
fn term_after(n: &Node, program: Program) -> u64 {
    let Program {
        serving,
        mut controller,
    } = program;
    drop(serving);
    let pid = i32::try_from(controller.0.id()).unwrap();
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let status = controller.exit_within(Duration::from_secs(60));
    assert!(status.success(), "{status}: {}", controller.stderr());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let store = common::ctl(&n.a).join("store");
    let read = rt
        .block_on(torngat_store::recover::summary(&store))
        .unwrap();
    read.vote.unwrap().term
}

/// E1, E9 (#144 S2-6e): the serving program killed on the leader, several times, costs no
/// election: the controller program runs on, the term is what a run without a kill gives, and
/// its next process serves again, the node in step. S6-N1: that one starts with the cluster's
/// keys, the CA's directory and the member key unreadable to it (as on a node, where its user
/// cannot open them): it needs none of them.
#[test]
fn the_serving_program_killed_changes_no_term() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let served = || {
        let mut program = n.program();
        n.wait_api(&mut program);
        n.until("active", |r| r["status"]["phase"] == "active");
        program
    };
    // What a run without a kill adds to the term.
    let first = term_after(&n, served());
    let second = term_after(&n, served());

    let mut program = served();
    let hidden = ["keys", "pki", "member"].map(|d| common::ctl(&n.a).join(d));
    let hide = |mode| {
        for d in &hidden {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    hide(0o000);
    for _ in 0..3 {
        let pid = program.serving.pid();
        program.serving.kill();
        let end = Instant::now() + Duration::from_secs(30);
        while program.serving.pid() == pid || !n.api_up() {
            assert!(Instant::now() < end, "{}", program.serving.stderr());
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(program.running(), "{}", program.stderr());
    }
    hide(0o700);
    n.until("active", |r| r["status"]["phase"] == "active");
    assert_eq!(
        term_after(&n, program) - second,
        second - first,
        "an election"
    );
}

/// E4, S6-N3 (Q519 a, #144 S2-6e): the controller program killed: its serving program ends with a
/// failure, its ports closed, and its next process waits for the next run; it serves that run.
#[test]
fn the_serving_program_ends_when_its_controller_program_is_another_run() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let controller = n.controller();
    let mut serving = n.serve();
    n.wait_api(&mut serving);
    controller.kill();
    let status = serving.exit_within(Duration::from_secs(30));
    assert!(!status.success(), "a clean exit is not started again");
    assert!(!n.serves(), "a listener left");
    let mut serving = n.serve();
    std::thread::sleep(Duration::from_secs(2));
    assert!(!n.serves() && serving.running(), "{}", serving.stderr());
    let _controller = n.controller();
    n.wait_api(&mut serving);
    assert!(serving.running());
}

/// #144 S2-6e, review round 1: the serving program told to stop refuses new connections at once,
/// answers the API's requests under way, then ends with 0; one that never comes to its end holds
/// the stop no longer than the servers' grace.
#[test]
fn the_serving_program_answers_the_requests_under_way_before_it_ends() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let mut serving = n.serve();
    n.wait_api(&mut serving);
    // Its connection to the control endpoint has a grace of its own, which would hide the API's.
    agent.kill();
    let ca = std::fs::read(n.a.join("identity/ca.pem")).unwrap();
    let begun = |api: &str| {
        let tcp = TcpStream::connect(api).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut tls = common::tls_over(tcp, &ca, Some(&KEY.0));
        tls.write_all(b"GET /v1/version HTTP/1.1\r\nHost: x\r\n")
            .unwrap();
        tls
    };
    let mut requests = [begun(&n.api), begun(&n.api_tls)];
    let _never_ends = begun(&n.api_tls);
    // Read by the server.
    std::thread::sleep(Duration::from_millis(500));
    let stopped = Instant::now();
    let pid = rustix::process::Pid::from_raw(i32::try_from(serving.0.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    while TcpStream::connect(&n.api).is_ok() || TcpStream::connect(&n.api_tls).is_ok() {
        assert!(stopped.elapsed() < Duration::from_millis(800), "accepting");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(300));
    for tls in &mut requests {
        tls.write_all(b"\r\n").unwrap();
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got);
        let got = String::from_utf8_lossy(&got).into_owned();
        assert!(got.starts_with("HTTP/1.1 200 OK"), "{got:?}");
    }
    let status = serving.exit_within(Duration::from_secs(10));
    assert!(status.success(), "{}", serving.stderr());
    assert!(!serving.stderr().contains("the stop took too long"));
}

/// S8-N2 (#144 S2-8b, fails first: no such socket): the serving program of a controller serves the
/// liveness stream on a socket of its own, `heard.sock` (0660) in its own directory (2750), there
/// only once the control endpoint listens. A client, as the scheduling program's will be (here
/// this test's own user), hears the node whose agent sends its heartbeats. A second serving
/// program's life takes the place of a socket its killed one left. The stop ends the client's
/// call and removes the socket, within the servers' grace. (A member without the services has
/// none: `a_standby_serves_the_api_with_a_certificate_the_leader_issued`.)
#[test]
fn the_serving_program_serves_the_liveness_socket_in_mode_services_only() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let heard = n.seam().join("heard");
    let socket = heard.join("heard.sock");
    // No controller program answers yet: nothing.
    let mut serving = n.serve();
    std::thread::sleep(Duration::from_secs(2));
    assert!(!heard.exists() && serving.running());
    let _controller = n.controller();
    let bound = |serving: &mut Running| {
        let end = Instant::now() + Duration::from_secs(60);
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(serving.running(), "{}", serving.stderr());
            assert!(Instant::now() < end, "never bound: {}", serving.stderr());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(TcpStream::connect(&n.control).is_ok(), "before the control");
    };
    bound(&mut serving);
    let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777;
    assert!(
        std::fs::symlink_metadata(&socket)
            .unwrap()
            .file_type()
            .is_socket()
    );
    assert_eq!((mode(&heard), mode(&socket)), (0o2750, 0o660));
    // Killed, its socket's file stays; the next one takes its place.
    serving.kill();
    assert!(socket.exists());
    let mut serving = n.serve();
    bound(&mut serving);

    let node: uuid::Uuid = {
        n.wait_api(&mut serving);
        let record = n.record();
        let uid = record["metadata"]["uid"].as_str().expect("the node's uid");
        uid.parse().unwrap()
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _in = rt.enter();
    let l = torngat_seam::heard::Listener::start(
        torngat_seam::heard::Config {
            path: socket.clone(),
            server_uid: rustix::process::geteuid().as_raw(),
        },
        torngat_seam::SchedulerStatusHandle::default(),
    );
    let end = Instant::now() + Duration::from_secs(60);
    while l.last_heard(node).is_none() {
        assert!(Instant::now() < end, "not heard: {}", serving.stderr());
        std::thread::sleep(Duration::from_millis(50));
    }
    // Two programs, one clock: heard lately, and not in the future.
    let ago = l.last_heard(node).unwrap().elapsed();
    assert!(ago < Duration::from_secs(10), "{ago:?}");
    assert!(l.since().is_some());

    let pid = rustix::process::Pid::from_raw(i32::try_from(serving.0.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let status = serving.exit_within(Duration::from_secs(20));
    assert!(status.success(), "{}", serving.stderr());
    assert!(!serving.stderr().contains("the stop took too long"));
    assert!(!socket.exists(), "left after the stop");
    let end = Instant::now() + Duration::from_secs(10);
    while l.since().is_some() {
        assert!(Instant::now() < end, "it can still tell");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// #144 S2-8b, review round 1: a start that cannot bind the liveness stream's socket fails, also
/// when all else would be served: the program ends with a failure, for its unit to start it again.
#[test]
fn a_serving_program_that_cannot_bind_the_liveness_socket_fails() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let end = Instant::now() + Duration::from_secs(60);
    while !n.seam().is_dir() {
        assert!(Instant::now() < end, "no seam");
        std::thread::sleep(Duration::from_millis(20));
    }
    let heard = n.seam().join("heard");
    std::fs::write(&heard, b"not a directory").unwrap();
    let mut serving = n.serve();
    let status = serving.exit_within(Duration::from_secs(60));
    assert!(!status.success());
    let said = serving.stderr();
    assert!(said.contains(heard.to_str().unwrap()), "{said}");
    assert!(TcpStream::connect(&n.control).is_err());
}

/// A connection whose TLS handshake is in progress when the serving program is told to stop is
/// served: the handshake ends and the request sent with it is answered, on both of the API's
/// listeners (it was dropped before). Then the program ends with 0. The time given is short
/// (`STOP_HANDSHAKES`) and a loaded machine may be late: one of several rounds must be answered.
#[test]
fn the_serving_program_serves_a_handshake_under_way_at_its_stop() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let ca = std::fs::read(n.a.join("identity/ca.pem")).unwrap();
    let answered = |_| {
        let mut serving = n.serve();
        n.wait_api(&mut serving);
        let mut begun = [&n.api, &n.api_tls].map(|api| {
            let tcp = TcpStream::connect(api).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut tls = common::tls_over(tcp, &ca, Some(&KEY.0));
            common::all_but_the_last_flight(&mut tls);
            tls
        });
        serving.term();
        // Told. (A probe of the port could wait a second for the kernel's retry.)
        std::thread::sleep(Duration::from_millis(50));
        for tls in &mut begun {
            let _ = tls.write_all(b"GET /v1/version HTTP/1.1\r\nHost: x\r\n\r\n");
        }
        let got = begun.map(|mut tls| {
            let mut got = Vec::new();
            let _ = tls.read_to_end(&mut got);
            String::from_utf8_lossy(&got).into_owned()
        });
        let status = serving.exit_within(Duration::from_secs(10));
        assert!(status.success(), "{}", serving.stderr());
        got.iter().all(|got| got.starts_with("HTTP/1.1 200 OK"))
    };
    assert!((0..5).any(answered), "dropped at every stop");
}

/// The stop's second counts from the stop, not from the end of the handshakes: a client silent in
/// its TLS handshake and an unfinished request on the same listener hold it no longer together.
/// (A loaded machine may be late: one of several rounds must be in time.)
#[test]
fn a_silent_client_and_an_unfinished_request_hold_the_stop_for_one_grace() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let ca = std::fs::read(n.a.join("identity/ca.pem")).unwrap();
    let took = |_| {
        let mut serving = n.serve();
        n.wait_api(&mut serving);
        let _silent = TcpStream::connect(&n.api).unwrap();
        let mut unfinished =
            common::tls_over(TcpStream::connect(&n.api).unwrap(), &ca, Some(&KEY.0));
        unfinished
            .write_all(b"GET /v1/version HTTP/1.1\r\nHost: x\r\n")
            .unwrap();
        // Read by the server.
        std::thread::sleep(Duration::from_millis(300));
        let told = Instant::now();
        serving.term();
        let status = serving.exit_within(Duration::from_secs(10));
        assert!(status.success(), "{}", serving.stderr());
        told.elapsed()
    };
    let one_after_the_other = torngat_controller::STOP_HANDSHAKES + torngat_controller::STOP_GRACE;
    assert!(
        (0..5).map(took).any(|took| took < one_after_the_other),
        "held for both"
    );
}

/// Q521 a (#144 S2-6e): a controller whose serving program is away does not report that it runs
/// the controller's services, and reports it once the serving program serves.
#[test]
fn a_controller_whose_serving_program_is_away_does_not_report_its_services() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut controller = n.controller();
    let said = |c: &Running, what: &str| plain(&c.stderr()).matches(what).count();
    let (serves, no_more) = ("the serving program serves", "does not serve any more");
    std::thread::sleep(A_REPORT);
    assert!(controller.running(), "{}", controller.stderr());
    assert_eq!(said(&controller, serves), 0, "{}", controller.stderr());
    let mut serving = n.serve();
    n.wait_api(&mut serving);
    n.until("reported", |r| r["status"]["runs_controller"] == true);
    assert_eq!(said(&controller, serves), 1, "{}", controller.stderr());
    serving.kill();
    let end = Instant::now() + Duration::from_secs(10);
    while said(&controller, no_more) == 0 {
        assert!(Instant::now() < end, "{}", controller.stderr());
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(controller.running(), "{}", controller.stderr());
}

/// C1: the controller program killed leaves the agent running and its socket served; the program
/// started again (as its unit does) asks it and serves again.
#[test]
fn the_controller_program_killed_leaves_the_agent_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    program.kill();
    std::thread::sleep(Duration::from_secs(2));
    assert!(agent.running(), "the agent ended with the program");
    assert!(std::os::unix::net::UnixStream::connect(n.socket()).is_ok());
    let mut again = n.program();
    n.wait_api(&mut again);
    assert!(agent.running());
}

/// P2: the agent killed after it wrote the controller's role, before it restarted the program
/// (which runs the member without the controller's services): at the agent's next start the
/// program, asking again, finds another membership than its first and ends with a failure, for
/// its unit to start it again (`Restart=on-failure` restarts no clean exit); started again, it
/// runs the controller's services.
#[test]
fn a_switch_cut_before_the_restart_is_finished_at_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    // A controller member that has not switched yet: no services.
    n.set_role("agent");
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    std::thread::sleep(A_REPORT);
    assert!(program.running(), "{}", program.stderr());
    assert!(!n.api_up(), "the API runs without the controller's role");
    // The switch: the role written, then the agent killed before the restart.
    n.set_role("controller");
    agent.kill();
    let mut _agent = n.agent();
    n.wait_socket(&mut _agent);
    let status = program.exit_within(Duration::from_secs(60));
    assert!(
        !status.success(),
        "a clean exit is not started again by its unit"
    );
    let said = program.stderr();
    assert!(said.contains("another membership"), "{said}");
    // N3 (#144 S2-6e): the serving program, which served nothing for the member without the
    // services, goes on to the new run and serves it as a controller's.
    assert!(!n.serves(), "a listener of the run before");
    program.controller = n.controller();
    n.wait_api(&mut program);
    n.until("active", |r| r["status"]["phase"] == "active");
    let served = plain(&program.serving.stderr());
    assert!(served.contains("mode=Services"), "{served}");
}

/// The program's copy of its membership (#144 step 1, S1-6b).
fn copy_of(n: &Node) -> PathBuf {
    common::ctl(&n.a).join("member/membership.json")
}

/// Q7 a, spec R-d: a program started again while the agent is down runs on its own copy of its
/// membership (its store and its API, as a voter must); the agent started again later is asked,
/// names the same membership, and the program goes on.
#[test]
fn the_program_runs_on_its_own_copy_while_the_agent_is_away() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    assert!(copy_of(&n).exists(), "no copy made from the first hello");
    program.kill();
    agent.kill();
    let mut alone = n.program();
    n.wait_api(&mut alone);
    assert!(
        alone.stderr().contains("runs on its own copy"),
        "{}",
        alone.stderr()
    );
    let mut _agent = n.agent();
    n.wait_socket(&mut _agent);
    std::thread::sleep(A_REPORT);
    assert!(alone.running(), "{}", alone.stderr());
    assert!(n.api_up());
}

/// L1, L3 and H3 (S1-6b): the agent killed after it wrote a leave in `node.json` (no section, the
/// agent's role), before the program was stopped and its directory emptied. At its next start the
/// agent has the directory emptied, as the controller's user, only with the program's own evidence
/// that its membership ended, recorded in its copy: without it nothing is wiped; with it the
/// store, the member directory (key and copy) and the keys go.
#[test]
fn a_leave_cut_before_the_program_is_told_is_finished_at_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    program.kill();
    agent.kill();
    // The leave, as `node.json` is written for it: the agent's role, no section.
    let path = n.a.join("node.json");
    let mut cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    cfg.as_object_mut().unwrap().remove("member");
    std::fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    n.set_role("agent");
    let ctl = common::ctl(&n.a);

    // No evidence in the copy: the agent's word alone wipes nothing.
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let end = Instant::now() + Duration::from_secs(60);
    while !agent.stderr().contains("no evidence") {
        assert!(agent.running(), "{}", agent.stderr());
        assert!(Instant::now() < end, "{}", agent.stderr());
        std::thread::sleep(Duration::from_millis(200));
    }
    for kept in ["store", "member", "keys"] {
        assert!(ctl.join(kept).exists(), "{kept} wiped without evidence");
    }
    agent.kill();

    // The evidence recorded (here the answer `left`, as the program writes it before it reports).
    let mut copy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(copy_of(&n)).unwrap()).unwrap();
    copy["ended"] = "left".into();
    std::fs::write(copy_of(&n), serde_json::to_vec(&copy).unwrap()).unwrap();
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let end = Instant::now() + Duration::from_secs(60);
    while ["store", "member", "keys/platform.key"]
        .iter()
        .any(|p| ctl.join(p).exists())
    {
        assert!(agent.running(), "{}", agent.stderr());
        assert!(Instant::now() < end, "never wiped: {}", agent.stderr());
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A node that was a controller and served, its programs stopped: its serving program's directory
/// holds the two server keys that program made and an upload.
fn served_then_stopped(dir: &Path) -> Node {
    let n = Node::new(init(dir));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    program.kill();
    agent.kill();
    let upload = common::serving(&n.a).join("uploads/an-image");
    std::fs::create_dir_all(&upload).unwrap();
    std::fs::write(upload.join("part"), "bytes").unwrap();
    assert_eq!(server_keys(&n), 2, "not made by the serving program");
    n
}

/// How many of the serving program's two server keys are there.
fn server_keys(n: &Node) -> usize {
    ["tls/api.key", "tls/controller.key"]
        .iter()
        .filter(|f| common::serving(&n.a).join(f).exists())
        .count()
}

/// The serving program's directory of `n`, held as a serving program holds it.
fn hold_serving(n: &Node) -> std::fs::File {
    let held = std::fs::File::open(common::serving(&n.a)).unwrap();
    held.try_lock().unwrap();
    held
}

/// S6-N5 (#144 S2-6f): the end of a membership removes the API's key, the control and join
/// endpoints' and the uploads too, and is `cleared` only then. A leave cut after its mark, at the
/// agent's next starts: without the program's evidence neither directory is touched; with it, but
/// the serving program's directory held, the controller's is emptied and the membership is
/// `clearing` (`busy`), never `cleared`; cut there, the next start finishes it, though only the
/// serving program's directory is left.
#[test]
fn the_start_wipes_the_serving_directory_s_leftovers_too() {
    let dir = tempfile::tempdir().unwrap();
    let n = served_then_stopped(dir.path());
    let path = n.a.join("node.json");
    let mut cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let section = cfg.as_object_mut().unwrap().remove("member").unwrap();
    cfg["cleared_member"] = serde_json::json!({
        "version": 1,
        "cluster": section["cluster"],
        "id": section["id"],
    });
    std::fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    n.set_role("agent");
    let not_cleared = |agent: &Running| {
        let said = plain(&agent.stderr());
        assert!(!said.contains("membership is cleared"), "{said}");
    };

    let mut agent = n.agent();
    until_said(&mut agent, "reason=no_evidence");
    not_cleared(&agent);
    agent.kill();
    assert_eq!(server_keys(&n), 2, "wiped without evidence");

    let mut copy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(copy_of(&n)).unwrap()).unwrap();
    copy["ended"] = "left".into();
    std::fs::write(copy_of(&n), serde_json::to_vec(&copy).unwrap()).unwrap();
    let held = hold_serving(&n);
    let mut agent = n.agent();
    until_said(&mut agent, "reason=busy");
    not_cleared(&agent);
    agent.kill();
    for gone in ["store", "member", "keys/platform.key"] {
        assert!(!common::ctl(&n.a).join(gone).exists(), "{gone}");
    }
    assert_eq!(server_keys(&n), 2);
    drop(held);

    std::fs::remove_dir_all(common::ctl(&n.a)).unwrap();
    let mut agent = n.agent();
    until_said(&mut agent, "membership is cleared");
    let left = std::fs::read_dir(common::serving(&n.a)).unwrap().count();
    assert_eq!(left, 0, "left in the serving program's directory");
}

/// S6-N5 (#144 S2-6f): `member reset` empties the serving program's directory too, last, and says
/// so. When it cannot (here, the directory held), the command fails, and run again it finishes.
#[test]
fn member_reset_empties_the_serving_directory() {
    let dir = tempfile::tempdir().unwrap();
    let n = served_then_stopped(dir.path());
    let reset = |args: &[&str]| {
        use std::io::Write;
        let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args(["member", "reset", "--controller-child"])
            .args(args)
            .arg("--data")
            .arg(&n.a)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(b"yes\n").unwrap();
        let out = c.wait_with_output().unwrap();
        let said = [out.stdout, out.stderr].concat();
        (
            out.status.success(),
            String::from_utf8_lossy(&said).into_owned(),
        )
    };
    let held = hold_serving(&n);
    let (done, said) = reset(&["--controller", &n.control]);
    assert!(!done && said.contains("is not emptied"), "{said}");
    assert!(!common::ctl(&n.a).join("store").exists());
    assert_eq!(server_keys(&n), 2);
    drop(held);
    // A plain node now: neither asked nor given an address.
    let (done, said) = reset(&[]);
    assert!(done, "{said}");
    let serving = common::serving(&n.a);
    for part in ["tls", "uploads"] {
        let removed = format!("Removed {}.", serving.join(part).display());
        assert!(said.contains(&removed), "{said}");
    }
    assert_eq!(std::fs::read_dir(&serving).unwrap().count(), 0);
    let (done, said) = reset(&[]);
    assert!(!done && said.contains("nothing to reset"), "{said}");
}

/// `text` without its terminal colour sequences (`ESC [ ... m`, which the log puts around field
/// names and values).
fn plain(text: &str) -> String {
    text.split('\u{1b}')
        .enumerate()
        .map(|(i, part)| match part.find('m') {
            Some(m) if i > 0 => &part[m + 1..],
            _ => part,
        })
        .collect()
}

/// Waits up to a minute for `agent` to have said `what` (its colours left out).
fn until_said(agent: &mut Running, what: &str) {
    let end = Instant::now() + Duration::from_secs(60);
    while !plain(&agent.stderr()).contains(what) {
        assert!(agent.running(), "{}", agent.stderr());
        assert!(
            Instant::now() < end,
            "never said {what}: {}",
            agent.stderr()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// RR-2 (#240, spec row 4, M3): a leave cut after its mark was written (`node.json` with no
/// section and the mark of the id it ended), before the program was stopped and its directory
/// emptied. At the agent's next start the wipe runs first and its exit status decides what the
/// node reports: without the program's evidence it refuses with its own status, read from the
/// wipe's process, and the membership is `clearing` with the reason `no_evidence`; with it the
/// directory is emptied and the membership is `cleared`.
#[test]
fn a_leave_cut_after_the_mark_wipes_then_reports() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    program.kill();
    agent.kill();
    // The leave, as an end writes it: the agent's role, no section, the mark of its id.
    let path = n.a.join("node.json");
    let mut cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let section = cfg.as_object_mut().unwrap().remove("member").unwrap();
    cfg["cleared_member"] = serde_json::json!({
        "version": 1,
        "cluster": section["cluster"],
        "id": section["id"],
    });
    std::fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    n.set_role("agent");
    let ctl = common::ctl(&n.a);

    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    until_said(&mut agent, "reason=no_evidence");
    assert!(
        !plain(&agent.stderr()).contains("membership is cleared"),
        "{}",
        agent.stderr()
    );
    assert!(ctl.join("store").exists(), "wiped without evidence");
    agent.kill();

    let mut copy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(copy_of(&n)).unwrap()).unwrap();
    copy["ended"] = "left".into();
    std::fs::write(copy_of(&n), serde_json::to_vec(&copy).unwrap()).unwrap();
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    until_said(&mut agent, "membership is cleared");
    for gone in ["store", "member", "keys/platform.key"] {
        assert!(!ctl.join(gone).exists(), "{gone}");
    }
}
