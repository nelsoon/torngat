//! The two programs of a member node as processes, the controller program not the agent's child
//! (`torngatd run --controller-external`: the test starts and stops it, as systemd does), #144
//! step 1, S1-6: what the death or restart of one does to the other (spec section 8, C1, C2, R-a),
//! and a switch to the controller's role whose restart of the program was cut short (P2).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

static KEY: std::sync::LazyLock<(String, String)> = std::sync::LazyLock::new(common::admin_key);

fn free() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

/// A first controller set up by `init` in `dir/a`.
fn init(dir: &Path) -> PathBuf {
    let a = dir.join("a");
    let out = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["init", "--admin-key", &KEY.1, "--name", "n1"])
        .args([
            "--tpm",
            "optional",
            "--tpm-device",
            "none",
            "--allow-unsealed-root",
        ])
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

/// Where the two programs of node `a` listen.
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

    /// The controller program, as its unit starts it.
    fn program(&self) -> Running {
        Running::new(
            Command::new(env!("CARGO_BIN_EXE_torngatd"))
                .args([
                    "controller",
                    "--control",
                    &self.control,
                    "--join",
                    &self.join,
                ])
                .args(["--api", &self.api, "--api-tls", &self.api_tls])
                .arg("--data")
                .arg(common::ctl(&self.a))
                .arg("--socket")
                .arg(self.socket())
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
    let mut again = n.program();
    n.wait_api(&mut again);
}
