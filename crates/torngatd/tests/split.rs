//! The programs of a member node as processes, the controller program, its serving program and
//! its scheduling program not the agent's children (`torngatd run --controller-external`: the test
//! starts and stops them, as systemd does), #144 step 1, S1-6, S2-6e and S2-8c: what the death or
//! restart of one does to the others (spec section 8, C1, C2, R-a; the serving program's E1, E4,
//! E9, E11, N3; the scheduling program's E11', E12, E21 to E24, K2), and a switch to the
//! controller's role whose restart of the program was cut short (P2).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static KEY: std::sync::LazyLock<(String, String)> = std::sync::LazyLock::new(common::admin_key);

/// A port kept bound by this test binary until it exits (see `common::free`).
fn free() -> String {
    common::free().to_string()
}

/// A first controller set up by `init` in `dir/a`.
fn init(dir: &Path) -> PathBuf {
    init_with(dir, &[])
}

/// The same, with `extra` arguments.
fn init_with(dir: &Path, extra: &[&str]) -> PathBuf {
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
        .args(extra)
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

/// A client program as its unit runs it (`Restart=on-failure`, here after half a second):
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

    /// Waits up to a minute for the present process to have said `what`.
    fn until_said(&self, what: &str) {
        until_said(&mut self.now.lock().unwrap(), what);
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

/// The controller program with its serving, its scheduling, the operators' and the customers' program,
/// in the order systemd stops them (the first three at once); it starts them in the reverse one.
struct Program {
    tenant: Serving,
    platform: Serving,
    scheduling: Serving,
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
    /// The controller program killed at once (`SIGKILL`), and the other four stopped.
    fn kill(self) {
        self.controller.kill();
    }
}

/// The two listeners of a side of the API, each with the name its certificate has.
type Listeners<'a> = Vec<(&'a String, &'static str)>;

/// What starts a program that has a side of the API, with that side's listeners.
type OfSide<'a> = (fn(&Node) -> Running, Listeners<'a>);

/// Whether both of `apis` accept.
fn accept(apis: &Listeners<'_>) -> bool {
    apis.iter().all(|(a, _)| TcpStream::connect(a).is_ok())
}

/// The API's name for browsers, in the tests' certificate.
const BROWSERS_NAME: &str = "api.example";

/// Where the programs of node `a` listen.
#[derive(Clone)]
struct Node {
    a: PathBuf,
    control: String,
    api: common::Apis,
    browsers: String,
    platform_api_tls: String,
    join: String,
    /// The key file of a service account of `acme` that has the role `admin` there, once there is one
    /// ([`Node::gets_a_customer`]).
    customer: Arc<OnceLock<String>>,
}

impl Node {
    fn new(a: PathBuf) -> Self {
        Self {
            a,
            control: free(),
            api: common::Apis::free(),
            browsers: free(),
            platform_api_tls: free(),
            join: free(),
            customer: Arc::default(),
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

    /// The controller program with the other four, as its unit starts them.
    fn program(&self) -> Program {
        let controller = self.controller();
        Program {
            serving: self.serving(),
            scheduling: self.scheduling(),
            platform: self.platform(),
            tenant: self.tenant(),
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

    /// The scheduling program, as its unit runs it.
    fn scheduling(&self) -> Serving {
        let n = self.clone();
        Serving::new(move || n.schedule())
    }

    /// One process of the scheduling program.
    fn schedule(&self) -> Running {
        Running::new(
            Command::new(env!("CARGO_BIN_EXE_torngatd"))
                .args(["schedule", "--seam-dir"])
                .arg(self.seam())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    /// The operators' program, as its unit runs it.
    fn platform(&self) -> Serving {
        let n = self.clone();
        Serving::new(move || n.operators())
    }

    /// One process of the operators' program.
    fn operators(&self) -> Running {
        Running::new(
            Command::new(env!("CARGO_BIN_EXE_torngatd"))
                .args(["platform", "--platform-api", &self.api.operators])
                .args(["--platform-api-tls", &self.platform_api_tls])
                .arg("--seam-dir")
                .arg(self.seam())
                .arg("--data")
                .arg(common::platform(&self.a))
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    /// The customers' program, as its unit runs it.
    fn tenant(&self) -> Serving {
        let n = self.clone();
        Serving::new(move || n.customers())
    }

    /// One process of the customers' program.
    fn customers(&self) -> Running {
        self.customers_with(&[])
    }

    /// The same, with `extra` arguments.
    fn customers_with(&self, extra: &[&str]) -> Running {
        Running::new(
            Command::new(env!("CARGO_BIN_EXE_torngatd"))
                .args(["tenant", "--api-tls", &self.api.customers])
                .args(["--api-browsers", &self.browsers, "--sites"])
                .arg(self.sites())
                .arg("--seam-dir")
                .arg(self.seam())
                .arg("--data")
                .arg(self.tenant_dir())
                .args(extra)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    /// The customers' program's directory, beside the controller program's.
    fn tenant_dir(&self) -> PathBuf {
        common::tenant(&self.a)
    }

    /// What its operator gives for browsers: nothing, until [`Node::open_to_browsers`].
    fn sites(&self) -> PathBuf {
        self.a.with_extension("sites")
    }

    /// Puts the names of the web interface there and a certificate for the API's: that certificate.
    fn open_to_browsers(&self) -> Vec<u8> {
        let tls = self.sites().join("tls/api");
        std::fs::create_dir_all(&tls).unwrap();
        let names = "SIGN_IN=https://login.example\nAPPLICATION=https://console.example\n\
                     API=https://api.example:8446\n";
        std::fs::write(self.sites().join("names"), names).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let of = rcgen::CertificateParams::new(vec![BROWSERS_NAME.to_owned()]).unwrap();
        let cert = of.self_signed(&key).unwrap().pem();
        std::fs::write(tls.join("cert.pem"), &cert).unwrap();
        std::fs::write(tls.join("key.pem"), key.serialize_pem()).unwrap();
        let private = std::os::unix::fs::PermissionsExt::from_mode(0o640);
        std::fs::set_permissions(tls.join("key.pem"), private).unwrap();
        cert.into_bytes()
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

    /// Whether both sides of the API accept.
    fn api_up(&self) -> bool {
        accept(&self.customers_apis()) && self.operators_up()
    }

    fn operators_up(&self) -> bool {
        accept(&self.operators_apis())
    }

    /// The customers' program's listener for programs, with the name its certificate has.
    fn customers_apis(&self) -> Listeners<'_> {
        vec![(&self.api.customers, torngat_pki::API_NAME)]
    }

    /// The operators' program's two.
    fn operators_apis(&self) -> Listeners<'_> {
        [&self.api.operators, &self.platform_api_tls]
            .map(|a| (a, torngat_pki::PLATFORM_NAME))
            .to_vec()
    }

    fn sides(&self) -> [OfSide<'_>; 2] {
        [
            (Self::operators, self.operators_apis()),
            (Self::customers, self.customers_apis()),
        ]
    }

    /// Whether the serving program's two listeners accept.
    fn nodes_up(&self) -> bool {
        [&self.control, &self.join].map(|a| TcpStream::connect(a).is_ok()) == [true; 2]
    }

    /// Whether one of the three programs' five listeners accepts.
    fn serves(&self) -> bool {
        let apis = [self.customers_apis(), self.operators_apis()].concat();
        apis.iter()
            .map(|(a, _)| *a)
            .chain([&self.control, &self.join])
            .any(|a| TcpStream::connect(a).is_ok())
    }

    /// The node `n1` as the API gives it.
    fn record(&self) -> serde_json::Value {
        self.call("GET", "/v1/platform/nodes/n1", None).1
    }

    /// The API's whole answer to `request`: in a customer's organization, once there is one, to a
    /// service account of theirs, on the network; anywhere else to the administrator.
    fn exchange(&self, request: &[u8]) -> Vec<u8> {
        let ca = std::fs::read(self.a.join("identity/ca.pem")).unwrap();
        let head = String::from_utf8_lossy(&request[..request.len().min(80)]);
        match self.customer.get() {
            Some(key) if head.contains(" /v1/orgs/acme") => {
                common::exchange(&self.api.customers, &ca, Some(key), request)
            }
            _ => self.api.exchange(&ca, Some(&KEY.0), request),
        }
    }

    /// The API's answer to such a request: its status and body.
    fn call(
        &self,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let request = format!(
            "{method} {uri} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        answer(&self.exchange(request.as_bytes()))
    }

    /// Makes the organization `acme`, if it is not there, and its project `web` as a customer does:
    /// with the operator's code a passkey is made on the sign-in's page, the super admin signs in
    /// with it, and makes a service account with the role `admin`, whose key does the rest
    /// ([`Node::exchange`]). `trusted`: of [`Node::open_to_browsers`], before the program started. The
    /// headers of the account's session, for what no service account may do.
    fn gets_a_customer(&self, trusted: &[u8]) -> String {
        use serde_json::json;
        // Asked again while a controller that has just begun to lead is not ready.
        let end = Instant::now() + Duration::from_secs(60);
        let until_ready = |ask: &dyn Fn() -> Option<Vec<u8>>, what: &str| loop {
            let got = ask();
            let told = got.as_deref().map(answer);
            if let (Some(got), Some((200 | 201 | 409, v))) = (got, told.clone()) {
                return (v, got);
            }
            let not_ready = told.as_ref().is_none_or(|(status, _)| *status == 503);
            assert!(not_ready && Instant::now() < end, "{what}: {told:?}");
            std::thread::sleep(Duration::from_millis(100));
        };
        let operator = |uri: &str| {
            let body = r#"{"spec": {}}"#;
            let body = if uri.contains('?') { body } else { "{}" };
            let ask = post(uri, "", body);
            until_ready(&|| Some(self.exchange(ask.as_bytes())), uri).0
        };
        operator("/v1/platform/organizations?organization_id=acme");
        let code = operator("/v1/platform/organizations/acme:newSetupCode");
        let page = |headers: &str, uri: &str, body: &serde_json::Value| {
            let ask = post(&format!("/v1/orgs/acme{uri}"), headers, &body.to_string());
            let sent = || {
                let tcp = TcpStream::connect(&self.browsers).ok()?;
                common::over(tcp, BROWSERS_NAME, trusted, None, ask.as_bytes()).ok()
            };
            until_ready(&sent, uri)
        };
        let from = "Origin: https://login.example\r\n";
        let step = |step: &str, body| page(from, &format!("/passkeys:{step}"), &body);
        let code = code["code"].as_str().unwrap();
        let key =
            torngat_apiserver::testing::use_super_admin_code(code, |of, body| step(of, body).0);
        let asked = step("challenge", json!({})).0;
        let (_, told) = step("signIn", key.answer(&asked));
        let told = String::from_utf8(told).unwrap();
        let (_, cookie) = told.split_once("set-cookie: ").unwrap();
        let (cookie, _) = cookie.split_once(';').unwrap();

        let of = format!("Origin: https://console.example\r\nCookie: {cookie}\r\n");
        let made = |uri: &str, body| drop(page(&of, uri, &body));
        let (key, fingerprint) = torngat_pki::admin::new_admin_key("ops").unwrap();
        made("/serviceAccounts?service_account_id=ops", json!({}));
        let first = json!({"name": "first", "fingerprint": fingerprint.to_string()});
        made("/serviceAccounts/ops/keys", first);
        let ops = json!({"kind": "service_account", "account": "ops",
            "owner": {"kind": "organization", "org": "acme"}});
        let admin = json!({"spec": {"role": "admin", "principal": ops}});
        made("/roleBindings", admin);
        self.customer.set(key.to_string()).unwrap();
        made("/projects?project_id=web", json!({"spec": {}}));
        of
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

    /// Waits for the listeners of both sides of the API and for what nodes reach: the controller's
    /// services run.
    fn wait_api(&self, program: &mut Running) {
        self.wait_nodes(program);
        self.wait_operators(program);
        self.wait_up(program, &self.customers_apis());
    }

    /// Waits for the operators', which the operators' program has alone.
    fn wait_operators(&self, program: &mut Running) {
        self.wait_up(program, &self.operators_apis());
    }

    /// Waits for what nodes reach, which the serving program has alone.
    fn wait_nodes(&self, program: &mut Running) {
        self.wait_for(program, || self.nodes_up());
    }

    fn wait_up(&self, program: &mut Running, apis: &Listeners<'_>) {
        self.wait_for(program, || accept(apis));
    }

    fn wait_for(&self, program: &mut Running, up: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(60);
        while !up() {
            assert!(program.running(), "the program ended: {}", program.stderr());
            assert!(Instant::now() < end, "its listeners never came up");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn set_role(&self, role: &str) {
        self.edit_config(|cfg| {
            cfg["role"] = role.into();
            // A node of the agent's role reaches its controller at an address of its own.
            cfg["controller"] = self.control.as_str().into();
        });
    }

    fn edit_config(&self, edit: impl FnOnce(&mut serde_json::Value)) {
        let path = self.a.join("node.json");
        let mut cfg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        edit(&mut cfg);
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
    n.wait_nodes(&mut serving);
    assert_eq!(server_keys(&n), 1);
}

/// #571: the API is the customers' program's and the operators' program's. The serving program at
/// work opens none of its listeners, and has removed the keys and the certificates it had for them
/// before.
#[test]
fn the_serving_program_opens_no_customers_listener() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let old = [
        "tls/api.key",
        "tls/api.pem",
        "tls/platform-api.key",
        "tls/platform-api.pem",
    ]
    .map(|f| common::serving(&n.a).join(f));
    std::fs::create_dir_all(old[0].parent().unwrap()).unwrap();
    for f in &old {
        std::fs::write(f, "of the release before").unwrap();
    }
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let mut serving = n.serve();
    n.wait_nodes(&mut serving);
    // It opens all of its listeners before it says that it serves.
    until_said(&mut serving, "torngatd serving");
    for (api, _) in [n.customers_apis(), n.operators_apis()].concat() {
        assert!(TcpStream::connect(api).is_err(), "{api}");
    }
    assert!(old.iter().all(|f| !f.exists()), "the old pair is kept");
    let said = plain(&serving.stderr());
    assert!(said.contains("another program has its own"), "{said}");
}

/// The files under `dir`, by their paths from `top` in order, that are a private key: by the name, or by
/// what is in them.
fn private_keys(top: &Path, dir: &Path) -> Vec<String> {
    let mut keys = Vec::new();
    for f in std::fs::read_dir(dir).unwrap() {
        let path = f.unwrap().path();
        let text = || std::fs::read(&path).unwrap_or_default();
        let is_key = || {
            path.extension().is_some_and(|e| e == "key")
                || text().windows(11).any(|w| w == b"PRIVATE KEY")
        };
        if path.is_dir() {
            keys.extend(private_keys(top, &path));
        } else if is_key() {
            keys.push(path.strip_prefix(top).unwrap().display().to_string());
        }
    }
    keys.sort();
    keys
}

/// #571: the customers' program answers on the customers' listener, under `api.torngat`,
/// with a key and a certificate that it asked for itself; so it does without the serving program.
/// It has that key alone, and none of the programs beside it has it; each has its own.
#[test]
fn the_customers_program_serves_the_customers_listeners() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let (mut serving, mut operators) = (n.serve(), n.operators());
    n.wait_nodes(&mut serving);
    n.wait_operators(&mut operators);
    let mut tenant = n.customers();
    n.wait_up(&mut tenant, &n.customers_apis());
    let ca = std::fs::read(n.a.join("identity/ca.pem")).unwrap();
    let answers = || {
        for (api, name) in n.customers_apis() {
            let tcp = TcpStream::connect(api).unwrap();
            let ask = b"GET /v1/version HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
            let got = common::over(tcp, name, &ca, Some(&KEY.0), ask).unwrap();
            let got = String::from_utf8_lossy(&got).into_owned();
            assert!(got.starts_with(of_a_key(name)), "{api}: {got}");
        }
    };
    answers();
    for f in ["tls/api.key", "tls/api.pem"] {
        assert!(n.tenant_dir().join(f).exists(), "{f}");
    }
    // Each program's keys lie in its own directory, and no other's.
    let keys = |dir: PathBuf| private_keys(&dir, &dir);
    let ctl = keys(common::ctl(&n.a));
    let ctl: Vec<_> = ctl.iter().map(String::as_str).collect();
    assert!(
        matches!(ctl[..], [platform, member, "pki/ca.key"]
            if platform == "keys/platform.key" && member.starts_with("member/peer-")),
        "{ctl:?}"
    );
    assert_eq!(keys(common::serving(&n.a)), ["tls/controller.key"]);
    assert_eq!(keys(common::platform(&n.a)), ["tls/platform-api.key"]);
    assert_eq!(keys(n.tenant_dir()), ["tls/api.key"]);
    serving.kill();
    answers();
    assert!(tenant.running(), "{}", tenant.stderr());
}

/// A request that posts `body`, with `headers` of its own (each a line).
fn post(uri: &str, headers: &str, body: &str) -> String {
    format!(
        "POST {uri} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{headers}\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// The status and the body of `got`, a whole answer.
fn answer(got: &[u8]) -> (u16, serde_json::Value) {
    let end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&got[..end]);
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (
        status,
        serde_json::from_slice(&got[end..]).unwrap_or_default(),
    )
}

/// N1, with the real programs: on the customers' network listener a person exchanges their provider's
/// token for a session and has what is granted to them, and a service account's key opens what the
/// account may do; on the operators' listeners neither is a credential. The program
/// fetches the provider's keys itself, from the test's own provider: the one thing that is not as on a
/// node is where names lead (`--providers-at`), an argument that no release build has.
#[cfg(feature = "test-util")]
#[test]
fn a_person_and_a_service_account_are_served_by_the_customers_program() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let idp = rt.block_on(torngat_oidc::testing::Double::start());
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let _serving = n.serve();
    let mut operators = n.operators();
    n.wait_operators(&mut operators);
    let at = idp.address().to_string();
    let (web, sign_in) = ("https://console.example", "https://login.example");
    let of_browsers = n.open_to_browsers();
    let mut tenant = n.customers_with(&["--providers-at", at.as_str()]);
    n.wait_up(&mut tenant, &n.customers_apis());
    let browsers = (&n.browsers, BROWSERS_NAME);
    n.wait_up(&mut tenant, &vec![browsers]);

    let done = |uri: &str, body: serde_json::Value| {
        let (status, v) = n.call("POST", uri, Some(body));
        assert_eq!(status, 200, "{uri}: {v}");
    };
    // With nothing in it, as a first code asks.
    done(
        "/v1/platform/organizations?organization_id=acme",
        json!({"spec": {}}),
    );
    let ca = std::fs::read(n.a.join("identity/ca.pem")).unwrap();
    // A request of a browser, or of what is no browser to a listener that is not for one.
    let page = |(addr, name): (&String, &'static str), line: &str, headers: &str, body: &str| {
        let ca = if name == BROWSERS_NAME {
            &of_browsers
        } else {
            &ca
        };
        let request = format!(
            "{line} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{headers}\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let tcp = TcpStream::connect(addr).unwrap();
        let got = common::over(tcp, name, ca, None, request.as_bytes()).unwrap();
        String::from_utf8(got).unwrap()
    };
    let from = format!("Origin: {sign_in}\r\n");
    let idp_s = "/v1/orgs/acme/identityProviders?identity_provider_id=idp";
    let provider = json!({"spec": {"issuer": torngat_oidc::testing::ISSUER,
        "audiences": ["torngat"], "web_client_id": "torngat", "ca": idp.ca()}});
    // Not by the operator, whose key does nothing there (Q839).
    let (status, v) = n.call("POST", idp_s, Some(provider.clone()));
    assert_eq!(status, 403, "{v}");
    assert_eq!(v["error"]["details"][0]["reason"], "ADMIN_KEY_REFUSED");
    let emergency = n.gets_a_customer(&of_browsers);
    done(idp_s, provider);
    done(
        "/v1/orgs/acme/serviceAccounts?service_account_id=app",
        json!({}),
    );
    let (app, fingerprint) = torngat_pki::admin::new_admin_key("app").unwrap();
    let first = json!({"name": "ci", "fingerprint": fingerprint.to_string()}).to_string();
    let keys = "POST /v1/orgs/acme/serviceAccounts/app/keys";
    let told = page(browsers, keys, &emergency, &first);
    assert!(told.starts_with("HTTP/1.1 200 "), "{told}");

    let ask = |listener: (&String, &'static str), who: (Option<&str>, &str), what: (&str, &str)| {
        let ((addr, name), (key, bearer), (method, uri)) = (listener, who, what);
        // The secret of the sign-in whose `nonce` the token has.
        let body = match method {
            "POST" => concat!(
                r#"{"grant": "provider_token", "client": "cli", "#,
                r#""secret": "c2lnbi1pbi1zZWNyZXQtb2YtdGhlLXRlc3RzLTAwMDA"}"#
            ),
            _ => "",
        };
        let bearer = match bearer {
            "" => String::new(),
            text => format!("Authorization: Bearer {text}\r\n"),
        };
        let request = format!(
            "{method} {uri} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{bearer}\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let tcp = TcpStream::connect(addr).unwrap();
        answer(&common::over(tcp, name, &ca, key, request.as_bytes()).unwrap())
    };
    let network = n.customers_apis()[0];
    const SESSIONS: &str = "/v1/orgs/acme/sessions";
    const CURRENT: &str = "/v1/orgs/acme/sessions/current";
    const NETWORKS: &str = "/v1/orgs/acme/projects/web/networks";
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let signed = idp.token(&json!({
        "iss": torngat_oidc::testing::ISSUER, "aud": "torngat", "sub": "ann", "iat": now,
        "exp": now + 600, "nonce": "torngatc1.dSyXDVhV18p5iWfENsclhwYrwbkve1U3P76CMn-khSU",
    }));
    // The provider's keys are fetched for the first token: the exchange asks to come again.
    let end = Instant::now() + Duration::from_secs(30);
    let made = loop {
        let (status, v) = ask(network, (None, &signed), ("POST", SESSIONS));
        if status == 201 {
            break v;
        }
        assert_eq!(status, 503, "{v}");
        assert!(Instant::now() < end, "{v}: {}", tenant.stderr());
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(!idp.requests().is_empty());
    let session = made["token"].as_str().unwrap();
    let ann = (None, session);
    let app = (Some(app.as_str()), "");

    // Each has what is granted to them, and no more.
    for who in [ann, app] {
        let (status, v) = ask(network, who, ("GET", NETWORKS));
        assert_eq!(status, 403, "{v}");
    }
    for principal in [
        json!({"kind": "user", "provider": "idp", "id": "ann"}),
        json!({"kind": "service_account", "owner": {"kind": "organization", "org": "acme"},
               "account": "app"}),
    ] {
        let role = json!({"spec": {"role": "viewer", "principal": principal}});
        done("/v1/orgs/acme/projects/web/roleBindings", role);
    }
    for who in [ann, app] {
        let (status, v) = ask(network, who, ("GET", NETWORKS));
        assert_eq!(status, 200, "{v}");
        let (status, _) = ask(network, who, ("DELETE", &format!("{NETWORKS}/n1")));
        assert_eq!(status, 403);
        // Nowhere but on that listener.
        for listener in n.operators_apis() {
            let (status, v) = ask(listener, who, ("GET", NETWORKS));
            assert_eq!(status, 401, "{listener:?}: {v}");
        }
    }
    let (status, v) = ask(network, ann, ("DELETE", CURRENT));
    assert_eq!(status, 200, "{v}");
    assert_eq!(ask(network, ann, ("GET", NETWORKS)).0, 401);

    // In a browser: the page of the sign-in gets a cookie, with which the application's reads.
    let of_web = idp.token(&json!({
        "iss": torngat_oidc::testing::ISSUER, "aud": "torngat", "sub": "ann", "iat": now,
        "exp": now + 600, "nonce": "torngatw1.abc",
    }));
    // Where to sign in, asked by the page before anybody is known.
    let told = page(browsers, "GET /v1/orgs/acme/signIn", &from, "");
    assert!(told.starts_with("HTTP/1.1 200 "), "{told}");
    assert!(told.contains(r#""client_id":"torngat""#), "{told}");
    let told = page(
        browsers,
        &format!("POST {SESSIONS}"),
        &format!("Origin: {sign_in}\r\nAuthorization: Bearer {of_web}\r\n"),
        r#"{"grant": "provider_token", "client": "web"}"#,
    );
    assert!(told.starts_with("HTTP/1.1 201 "), "{}", tenant.stderr());
    let (_, cookie) = told.split_once("set-cookie: ").unwrap();
    let (cookie, _) = cookie.split_once(';').unwrap();
    let of = |origin: &str| format!("Origin: {origin}\r\nCookie: {cookie}\r\n");
    let get = format!("GET {NETWORKS}");
    let told = page(browsers, &get, &of(web), "");
    assert!(told.starts_with("HTTP/1.1 200 "), "{told}");
    assert!(told.contains(&format!("access-control-allow-origin: {web}\r\n")));
    let told = page(browsers, &get, &of("https://blog.example"), "");
    assert!(told.starts_with("HTTP/1.1 403 "), "{told}");
    for listener in [n.customers_apis(), n.operators_apis()].concat() {
        let told = page(listener, &get, &of(web), "");
        assert!(told.starts_with("HTTP/1.1 401 "), "{listener:?}: {told}");
    }
    let asks = "Access-Control-Request-Method: GET\r\n";
    let asks = format!("Origin: {web}\r\n{asks}");
    let told = page(browsers, &format!("OPTIONS {NETWORKS}"), &asks, "");
    assert!(told.starts_with("HTTP/1.1 204 "), "{told}");
    // No certificate is asked for there: a client's key is not even shown, and opens nothing.
    let whoami = "/v1/orgs/acme/whoami";
    // On the network listener an administrator's key is known, and does nothing (Q839).
    for (key, there) in [(Some(KEY.0.as_str()), 403), (app.0, 200)] {
        assert_eq!(ask(network, (key, ""), ("GET", whoami)).0, there);
        let request = format!("GET {whoami} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        let tcp = TcpStream::connect(browsers.0).unwrap();
        let told = common::over(tcp, browsers.1, &of_browsers, key, request.as_bytes());
        assert_eq!(answer(&told.unwrap()).0, 401);
    }

    // The log says which session it was, and holds no secret of it, nor the provider's token.
    let said = plain(&tenant.stderr());
    let id = made["session"]["id"].as_str().unwrap();
    let line = format!("session=\"{id}\" method=DELETE path={CURRENT}");
    assert!(said.contains(&line), "{said}");
    for secret in [session, cookie].map(|text| text.rsplit('.').next().unwrap()) {
        assert!(!said.contains(secret));
    }
    for secret in [&signed, &of_web] {
        assert!(!said.contains(secret));
    }
}

/// The term of the store of `n`, once `program` is stopped as systemd stops the four units.
fn term_after(n: &Node, program: Program) -> u64 {
    let Program {
        tenant,
        platform,
        scheduling,
        serving,
        mut controller,
    } = program;
    drop((tenant, platform));
    drop(scheduling);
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
        while program.serving.pid() == pid || !n.nodes_up() {
            assert!(Instant::now() < end, "{}", program.serving.stderr());
            // #571: the API is served all along.
            assert!(n.api_up());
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
    n.wait_nodes(&mut serving);
    controller.kill();
    let status = serving.exit_within(Duration::from_secs(30));
    assert!(!status.success(), "a clean exit is not started again");
    assert!(!n.serves(), "a listener left");
    let mut serving = n.serve();
    std::thread::sleep(Duration::from_secs(2));
    assert!(!n.serves() && serving.running(), "{}", serving.stderr());
    let _controller = n.controller();
    n.wait_nodes(&mut serving);
    assert!(serving.running());
}

/// #144 S2-6e, review round 1: a program that serves the API told to stop refuses new connections at
/// once, answers the API's requests under way, then ends with 0; one that never comes to its end holds
/// the stop no longer than the servers' grace. Both do so: the operators' program (the test's name is
/// from before #571, when the serving program had this API) and the customers'.
#[test]
fn the_serving_program_answers_the_requests_under_way_before_it_ends() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let started = n.sides().map(|(start, apis)| {
        let mut program = start(&n);
        n.wait_up(&mut program, &apis);
        (program, apis)
    });
    for (program, apis) in started {
        answers_the_requests_under_way(&n, program, apis);
    }
}

/// How the answer to `GET /v1/version` with [`KEY`] begins on the side whose certificate has `name`: it is
/// known on the customers' too, and does nothing there (Q839).
fn of_a_key(name: &str) -> &'static str {
    if name == torngat_pki::API_NAME {
        "HTTP/1.1 403 Forbidden"
    } else {
        "HTTP/1.1 200 OK"
    }
}

/// `program`, which has the listeners `apis`, told to stop.
fn answers_the_requests_under_way(n: &Node, mut program: Running, apis: Listeners<'_>) {
    let ca = std::fs::read(n.a.join("identity/ca.pem")).unwrap();
    let begun = |(api, name): (&String, _)| {
        let tcp = TcpStream::connect(api).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut tls = common::tls_over(tcp, name, &ca, Some(&KEY.0));
        tls.write_all(b"GET /v1/version HTTP/1.1\r\nHost: x\r\n")
            .unwrap();
        tls
    };
    let mut requests: Vec<_> = apis.iter().map(|&api| (api.1, begun(api))).collect();
    let _never_ends = begun(*apis.last().unwrap());
    // Read by the server.
    std::thread::sleep(Duration::from_millis(500));
    let stopped = Instant::now();
    program.term();
    let accepts = |(a, _): &(&String, _)| TcpStream::connect(a).is_ok();
    while apis.iter().any(accepts) {
        assert!(stopped.elapsed() < Duration::from_millis(800), "accepting");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(300));
    for (name, tls) in &mut requests {
        tls.write_all(b"\r\n").unwrap();
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got);
        let got = String::from_utf8_lossy(&got).into_owned();
        assert!(got.starts_with(of_a_key(name)), "{got:?}");
    }
    let status = program.exit_within(Duration::from_secs(10));
    assert!(status.success(), "{}", program.stderr());
    assert!(!program.stderr().contains("the stop took too long"));
}

/// Who can write a node's local state owns the node, so `init` leaves `node.json`, `identity/` and
/// `pki/` to their owner: these directories closed to everyone else, the two they are in not
/// writable by another user, no file in them another user can write, no private key one can read.
#[test]
fn init_leaves_the_node_s_state_to_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let a = init(dir.path());
    let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
    let ctl = common::ctl(&a);
    for d in [&a, &ctl] {
        assert_eq!(mode(d) & 0o022, 0, "{}: {:o}", d.display(), mode(d));
    }
    let mut files = vec![a.join("node.json")];
    for d in [a.join("identity"), ctl.join("pki")] {
        assert_eq!(mode(&d), 0o700, "{}", d.display());
        files.extend(std::fs::read_dir(&d).unwrap().map(|f| f.unwrap().path()));
    }
    for (name, of) in [("node.key", "identity"), ("ca.key", "pki")] {
        assert!(
            files.iter().any(|f| f.ends_with(format!("{of}/{name}"))),
            "{files:?}"
        );
    }
    for f in files {
        let key = f.extension().is_some_and(|e| e == "key");
        let others = if key { 0o077 } else { 0o022 };
        assert_eq!(mode(&f) & others, 0, "{}: {:o}", f.display(), mode(&f));
    }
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

    let mut operators = n.operators();
    let node: uuid::Uuid = {
        n.wait_operators(&mut operators);
        let record = n.record();
        let uid = record["metadata"]["uid"].as_str().expect("the node's uid");
        uid.parse().unwrap()
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _in = rt.enter();
    let l = torngat_seam::heard::Listener::start(torngat_seam::heard::Config {
        path: socket.clone(),
        server_uid: rustix::process::geteuid().as_raw(),
    });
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

/// A connection whose TLS handshake is in progress when a program that serves the API is told to stop
/// is served: the handshake ends and the request sent with it is answered, on each of the API's
/// listeners (it was dropped before). Then the program ends with 0. The time given is short
/// (`STOP_HANDSHAKES`) and a loaded machine may be late: one of several rounds must be answered. So
/// for the operators' program (the test's name is from before #571, when the serving program had this
/// API) and for the customers'.
#[test]
fn the_serving_program_serves_a_handshake_under_way_at_its_stop() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let ca = std::fs::read(n.a.join("identity/ca.pem")).unwrap();
    let answered = |(start, apis): &OfSide<'_>| {
        let mut program = start(&n);
        n.wait_up(&mut program, apis);
        let begun = apis.iter().map(|&(api, name)| {
            let tcp = TcpStream::connect(api).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let mut tls = common::tls_over(tcp, name, &ca, Some(&KEY.0));
            common::all_but_the_last_flight(&mut tls);
            (name, tls)
        });
        let mut begun: Vec<_> = begun.collect();
        program.term();
        // Told. (A probe of the port could wait a second for the kernel's retry.)
        std::thread::sleep(Duration::from_millis(50));
        for (_, tls) in &mut begun {
            let _ = tls.write_all(b"GET /v1/version HTTP/1.1\r\nHost: x\r\n\r\n");
        }
        let got = begun.into_iter().map(|(name, mut tls)| {
            let mut got = Vec::new();
            let _ = tls.read_to_end(&mut got);
            got.starts_with(of_a_key(name).as_bytes())
        });
        let mut got = got.collect::<Vec<_>>().into_iter();
        let status = program.exit_within(Duration::from_secs(10));
        assert!(status.success(), "{}", program.stderr());
        got.all(|answered| answered)
    };
    for side in n.sides() {
        let name = side.1[0].1;
        assert!((0..5).any(|_| answered(&side)), "{name}: dropped each time");
    }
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
    let took = |(start, apis): &OfSide<'_>| {
        let mut program = start(&n);
        n.wait_up(&mut program, apis);
        let silent = apis.iter().map(|(a, _)| TcpStream::connect(a).unwrap());
        let _silent: Vec<_> = silent.collect();
        let unfinished = apis.iter().map(|&(a, name)| {
            let mut tls = common::tls_over(TcpStream::connect(a).unwrap(), name, &ca, Some(&KEY.0));
            tls.write_all(b"GET /v1/version HTTP/1.1\r\nHost: x\r\n")
                .unwrap();
            tls
        });
        let _unfinished: Vec<_> = unfinished.collect();
        // Read by the server.
        std::thread::sleep(Duration::from_millis(300));
        let told = Instant::now();
        program.term();
        let status = program.exit_within(Duration::from_secs(10));
        assert!(status.success(), "{}", program.stderr());
        told.elapsed()
    };
    let one_after_the_other = torngat_controller::STOP_HANDSHAKES + torngat_controller::STOP_GRACE;
    for side in n.sides() {
        let in_time = (0..5).any(|_| took(&side) < one_after_the_other);
        assert!(in_time, "{}: held for both", side.1[0].1);
    }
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
    let (mut serving, mut operators) = (n.serve(), n.operators());
    n.wait_nodes(&mut serving);
    n.wait_operators(&mut operators);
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
    for (api, _) in n.customers_apis() {
        assert!(TcpStream::connect(api).is_err(), "{api}: customers' API");
    }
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
    // services, goes on to the new run and serves it as a controller's; so does the operators'
    // program (#571), which served that member's API.
    assert!(!n.serves(), "a listener of the run before");
    program.controller = n.controller();
    n.wait_api(&mut program);
    n.until("active", |r| r["status"]["phase"] == "active");
    let served = plain(&program.serving.stderr());
    assert!(served.contains("torngatd serving"), "{served}");
    let served = plain(&program.platform.stderr());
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
/// holds the server key that program made and an upload, as one from before #571 does; the operators'
/// and the customers' program's hold one key each.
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
    assert_eq!(server_keys(&n), 1, "not made by the serving program");
    assert!(n.tenant_dir().join("tls/api.key").exists());
    let operators = common::platform(&n.a);
    assert!(operators.join("tls/platform-api.key").exists());
    n
}

/// How many server keys the serving program has: its one, or more if it had one that is not its own.
fn server_keys(n: &Node) -> usize {
    ["tls/api.key", "tls/platform-api.key", "tls/controller.key"]
        .iter()
        .filter(|f| common::serving(&n.a).join(f).exists())
        .count()
}

/// The serving program's directory of `n`, held as a serving program holds it. To let it go, unlock
/// it: closed only, it stays held by a process that another test just started (#139).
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
    assert_eq!(server_keys(&n), 1, "wiped without evidence");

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
    assert_eq!(server_keys(&n), 1);
    held.unlock().unwrap();

    std::fs::remove_dir_all(common::ctl(&n.a)).unwrap();
    let mut agent = n.agent();
    until_said(&mut agent, "membership is cleared");
    let left = std::fs::read_dir(common::serving(&n.a)).unwrap().count();
    assert_eq!(left, 0, "left in the serving program's directory");
}

/// `torngatd member reset` on the node with `args`, answered `yes`: whether it succeeded, and what it
/// said.
fn member_reset(n: &Node, args: &[&str]) -> (bool, String) {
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
}

/// S6-N5 (#144 S2-6f): `member reset` empties the serving program's directory too, and says
/// so. When it cannot (here, the directory held), the command fails, and run again it finishes.
#[test]
fn member_reset_empties_the_serving_directory() {
    let dir = tempfile::tempdir().unwrap();
    let n = served_then_stopped(dir.path());
    let reset = |args: &[&str]| member_reset(&n, args);
    let held = hold_serving(&n);
    let (done, said) = reset(&["--controller", &n.control]);
    assert!(!done && said.contains("is not emptied"), "{said}");
    assert!(!common::ctl(&n.a).join("store").exists());
    assert_eq!(server_keys(&n), 1);
    held.unlock().unwrap();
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

/// A node that joined the cluster of a test with `torngatd join`, its agent run in the test over a
/// runtime that starts no guest: a node instances are placed on, and what it was told to run.
struct Worker {
    runtime: torngat_agent::FakeRuntime,
    root: PathBuf,
    cfg: torngat_agent::AgentConfig,
    agent: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Worker {
    /// `name` joined to `n`'s cluster with its state in `dir/<name>`, `active` with the role
    /// `compute`.
    fn join(rt: &tokio::runtime::Runtime, dir: &Path, n: &Node, name: &str) -> Self {
        let b = joined(dir, n, name);
        let file = |f: &str| std::fs::read(b.join("identity").join(f)).unwrap();
        // Hardware acceleration, whether or not this machine has it.
        let root = b.join("host");
        std::fs::create_dir_all(root.join("dev")).unwrap();
        std::fs::write(root.join("dev/kvm"), b"").unwrap();
        let cfg = torngat_agent::AgentConfig {
            controller_url: format!("https://{}", n.control),
            controller_name: "controller.torngat".into(),
            ca_pem: file("ca.pem"),
            cert_pem: file("node.pem"),
            key: torngat_agent::NodeKey::File(file("node.key")),
            cert_path: None,
            // Back soon after a restart of the serving program.
            reconnect: torngat_agent::backoff::Policy {
                max: Duration::from_secs(1),
                ..torngat_agent::backoff::Policy::AGENT
            },
            member: None,
            follow: Some(torngat_agent::controllers::Follow {
                node: name.into(),
                dir: b.clone(),
                own: None,
                loopback: true,
                member: false,
                speaks: torngat_agent::controllers::Speaks::THIS_RELEASE,
            }),
        };
        let mut worker = Self {
            runtime: torngat_agent::FakeRuntime::default(),
            root,
            cfg,
            agent: None,
        };
        worker.start(rt);
        let uri = format!("/v1/platform/nodes/{name}");
        // Read again when a pass wrote the record since (its `online`).
        loop {
            let node = eventually(n, &uri, "active", |r| r["status"]["phase"] == "active");
            let mut spec = node["spec"].clone();
            spec["roles"] = serde_json::json!(["compute"]);
            let body = serde_json::json!({"etag": node["metadata"]["etag"], "spec": spec});
            let (s, v) = n.call("PATCH", &uri, Some(body));
            if s != 409 {
                assert_eq!(s, 200, "{v}");
                break;
            }
        }
        eventually(n, &uri, "takes instances", |r| {
            r["status"]["compute"]["state"] == "active"
        });
        worker
    }

    /// Starts its agent.
    fn start(&mut self, rt: &tokio::runtime::Runtime) {
        let (root, cfg, runs) = (self.root.clone(), self.cfg.clone(), self.runtime.clone());
        self.agent = Some(rt.spawn(async move {
            // Started again when the roles it keeps change, as `torngatd` does.
            for _ in 0..8 {
                let stopped = torngat_agent::run_kept(
                    torngat_agent::Kept::with_host_root(root.clone()),
                    cfg.clone(),
                    runs.clone(),
                    // Pools are the directories of `host/pools`: there is none before a test makes one.
                    torngat_agent::storage::FileDriver::new(root.join("pools"), 1 << 33, false),
                    torngat_agent::storage::FakeCrypt::default(),
                    torngat_agent::import::FakeImageTool::default(),
                    torngat_agent::net::Off,
                )
                .await;
                assert_eq!(stopped, torngat_agent::Stopped::Roles);
            }
        }));
    }

    /// Stops its agent: the node is silent until it is started again.
    fn stop(&mut self) {
        if let Some(agent) = self.agent.take() {
            agent.abort();
        }
    }

    /// The ids of the instances it runs.
    fn runs(&self, rt: &tokio::runtime::Runtime) -> std::collections::BTreeSet<String> {
        let running = rt.block_on(torngat_agent::Runtime::running(&self.runtime));
        running.iter().map(ToString::to_string).collect()
    }
}

/// `name` joined to `n`'s cluster by `torngatd join`, its state in the directory answered,
/// `dir/<name>`.
fn joined(dir: &Path, n: &Node, name: &str) -> PathBuf {
    let b = dir.join(name);
    let port = |a: &str| a.rsplit(':').next().unwrap().to_owned();
    let body = serde_json::json!({"node": name});
    let (s, token) = n.call("POST", "/v1/platform/joinTokens", Some(body));
    assert_eq!(s, 200, "no join token");
    let token_file = dir.join(format!("{name}-token"));
    std::fs::write(&token_file, token["token"].as_str().unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["join", "--controller", "127.0.0.1", "--name", name])
        .args(["--join-port", &port(&n.join), "--control-port"])
        .args([&port(&n.control), "--token-file"])
        .arg(&token_file)
        .args(["--tpm", "off", "--allow-unsealed-root", "--data"])
        .arg(&b)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    b
}

/// `uri` as the API gives it once it says `what`, within a minute.
fn eventually(
    n: &Node,
    uri: &str,
    what: &str,
    says: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let (status, got) = n.call("GET", uri, None);
        if status == 200 && says(&got) {
            return got;
        }
        assert!(Instant::now() < end, "{uri} never {what}: {status} {got}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

const INSTANCES: &str = "/v1/orgs/system/projects/web/instances";

/// Asks for the instances `vm-<i>` of `range`, in a project of the platform's own organization, made
/// first if it is not there.
fn ask_for(n: &Node, range: std::ops::Range<usize>) {
    let uri = "/v1/orgs/system/projects?project_id=web";
    let (s, v) = n.call("POST", uri, Some(serde_json::json!({"spec": {}})));
    assert!(s == 200 || s == 409, "{uri}: {s} {v}");
    for i in range {
        make_instance(n, INSTANCES, &format!("vm-{i}"));
    }
}

fn make_instance(n: &Node, instances: &str, name: &str) {
    let uri = format!("{instances}?instance_id={name}");
    let body = serde_json::json!({"spec": {"vcpus": 1, "memory_mib": 64}});
    let (s, v) = n.call("POST", &uri, Some(body));
    assert_eq!(s, 200, "{v}");
}

/// The scheduler's state as the API shows it on the node `r`: its state and reason.
fn scheduler_of(r: &serde_json::Value) -> (&str, &str) {
    let s = &r["status"]["scheduler"];
    (
        s["state"].as_str().unwrap_or_default(),
        s["reason"].as_str().unwrap_or_default(),
    )
}

/// The process of `s` after the one of `pid`.
fn another(s: &Serving, pid: u32) {
    let end = Instant::now() + Duration::from_secs(30);
    while s.pid() == pid {
        assert!(Instant::now() < end, "never started again: {}", s.stderr());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// E21, E22, E23 (#144 S2-8c): the scheduling program killed several times during a burst of
/// creates, then during a burst of deletes. The API answers throughout and there is no election
/// (the store's term is what a run without a kill gives; killed as the serving program's part,
/// before S2-8c, it took the API down with it). Every instance is placed on one of the two nodes
/// and no instance on both, by the nodes' own word: what each was told to run. Every delete is
/// finished: each instance goes, and neither node runs one.
#[test]
fn the_scheduling_program_killed_mid_burst_places_nothing_twice() {
    const BURST: usize = 60;
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let served = || {
        let mut program = n.program();
        n.wait_api(&mut program);
        n.until("active", |r| r["status"]["phase"] == "active");
        program
    };
    let first = term_after(&n, served());
    let second = term_after(&n, served());

    let mut program = served();
    let workers = ["w1", "w2"].map(|w| Worker::join(&rt, dir.path(), &n, w));
    n.until("placing", |r| scheduler_of(r).0 == "placing");
    let kill = |program: &Program| {
        let pid = program.scheduling.pid();
        program.scheduling.kill();
        pid
    };

    // Killed with placements in flight: a third of the burst is asked for before each kill, and
    // the next third while it is away. Before the second and the third kill, an instance of the
    // new third is placed: the program killed is one that places.
    let runs = || workers.each_ref().map(|w| w.runs(&rt));
    let all = || runs().iter().map(|r| r.len()).sum::<usize>();
    for i in 0..3 {
        ask_for(&n, i * BURST / 3..(i + 1) * BURST / 3);
        let end = Instant::now() + Duration::from_secs(60);
        while i > 0 && all() <= i * BURST / 3 {
            assert!(Instant::now() < end, "round {i}: {:?}", runs());
            std::thread::sleep(Duration::from_millis(5));
        }
        let pid = kill(&program);
        assert!(n.api_up(), "the API stopped with the scheduling program");
        another(&program.scheduling, pid);
    }
    let end = Instant::now() + Duration::from_secs(90);
    while all() < BURST {
        assert!(Instant::now() < end, "never all placed: {:?}", runs());
        std::thread::sleep(Duration::from_millis(200));
    }
    // A second placement would come with the next passes.
    std::thread::sleep(Duration::from_secs(3));
    let [one, two] = runs();
    assert!(one.is_disjoint(&two), "placed twice: {one:?} {two:?}");
    assert_eq!(one.len() + two.len(), BURST);
    for i in 0..BURST {
        let placed = format!("/v1/platform/placement/instances?name=vm-{i}");
        let (_, vm) = n.call("GET", &placed, None);
        let vm = &vm["items"][0];
        let uid = vm["uid"].as_str().unwrap();
        let on = if one.contains(uid) { "w1" } else { "w2" };
        assert_eq!(vm["node"], on, "{vm}");
    }

    // Killed between the steps of the deletes.
    for i in 0..BURST {
        let (s, v) = n.call("DELETE", &format!("{INSTANCES}/vm-{i}"), None);
        assert_eq!(s, 200, "{v}");
        if i % (BURST / 3) == BURST / 6 {
            let pid = kill(&program);
            another(&program.scheduling, pid);
        }
    }
    let end = Instant::now() + Duration::from_secs(90);
    for i in 0..BURST {
        while n.call("GET", &format!("{INSTANCES}/vm-{i}"), None).0 != 404 {
            assert!(Instant::now() < end, "vm-{i} never deleted");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    assert!(runs().iter().all(|r| r.is_empty()), "{:?}", runs());
    assert!(program.running(), "{}", program.stderr());
    drop(workers);
    assert_eq!(
        term_after(&n, program) - second,
        second - first,
        "an election"
    );
}

/// E24 (#144 S2-8c, Q310 b, Q525 a; fails first: the reason did not exist): a leader whose
/// scheduling program never came, then came, then is held down. Its own node, and no other, shows
/// `scheduler_not_running` after about 5 s, with the `controller` role in `error`; the controller
/// program leads on, nothing is placed and the API answers. With the program there the state is
/// its own again and what waited is placed. The cluster has one voter, so that the lead stays shows
/// no hand-over refused or made: there is nobody to take it.
#[test]
fn a_leader_without_its_scheduling_program_says_so_and_keeps_the_lead() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let begun = time::OffsetDateTime::now_utc();
    let mut controller = n.controller();
    let mut serving = n.serve();
    // The state's one way to who asks: through this program (#571).
    let mut operators = n.operators();
    // For the instance asked for below.
    let _tenant = n.tenant();
    n.wait_api(&mut operators);
    // At each look: counted by the controller program, from its start, its lead or the scheduling
    // program's end, and not said before 5 s of it.
    let away = |r: &serde_json::Value| {
        let away = scheduler_of(r) == ("paused", "scheduler_not_running");
        if away {
            let shown = &r["status"]["scheduler"];
            let since = shown["since"].as_str().expect("since when");
            let rfc = &time::format_description::well_known::Rfc3339;
            let since = time::OffsetDateTime::parse(since, rfc).unwrap();
            assert!(since > begun, "{shown}");
            let after = time::OffsetDateTime::now_utc() - since;
            assert!(after >= Duration::from_secs(5), "{after}: {shown}");
        }
        away
    };
    n.until("not running", away);
    let shown = n.record()["status"]["scheduler"].clone();
    n.until("in error", |r| {
        let of = r["status"]["roles"].as_array();
        of.is_some_and(|roles| {
            roles.iter().any(|r| {
                r["role"] == "controller"
                    && r["health"]["state"] == "error"
                    && r["health"]["reason"] == "scheduler_not_running"
            })
        })
    });
    let worker = Worker::join(&rt, dir.path(), &n, "w1");
    ask_for(&n, 0..1);
    std::thread::sleep(Duration::from_secs(3));
    assert!(worker.runs(&rt).is_empty(), "placed by nobody");
    let (_, w1) = n.call("GET", "/v1/platform/nodes/w1", None);
    assert!(w1["status"]["scheduler"].is_null(), "{w1}");
    // One pause: its beginning does not move.
    assert_eq!(n.record()["status"]["scheduler"], shown);
    // Said by the program that knows, since #571 AS-3.
    let said = plain(&controller.stderr());
    let what = "leads and has no scheduling program";
    assert_eq!(said.matches(what).count(), 1, "{said}");

    let scheduling = n.schedule();
    n.until("placing", |r| scheduler_of(r).0 == "placing");
    let end = Instant::now() + Duration::from_secs(60);
    while worker.runs(&rt).is_empty() {
        assert!(Instant::now() < end, "{}", scheduling.stderr());
        std::thread::sleep(Duration::from_millis(100));
    }
    scheduling.kill();
    n.until("not running again", away);
    assert!(controller.running() && serving.running());
    assert!(!plain(&serving.stderr()).contains("no leader"));
}

/// E11', S8-N4 (#144 S2-8c): the scheduling program started with no controller program, or beside
/// one whose socket is there and answers nothing, waits: it calls the liveness socket, though one
/// listens, only once its controller program answered. Then it schedules, for one run of that
/// program: killed, it ends with a failure, for its unit to start it again.
#[test]
fn a_scheduling_program_without_its_controller_program_opens_nothing() {
    use std::os::unix::net::UnixListener;
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let heard = n.seam().join("heard");
    std::fs::create_dir_all(&heard).unwrap();
    let liveness = UnixListener::bind(heard.join("heard.sock")).unwrap();
    liveness.set_nonblocking(true).unwrap();
    let mut scheduling = n.schedule();
    let waits = |scheduling: &mut Running, why: &str| {
        std::thread::sleep(Duration::from_secs(4));
        assert!(scheduling.running(), "{why}: {}", scheduling.stderr());
        let called = liveness.accept();
        let none = called.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock);
        assert!(none, "{why}: the liveness socket was called");
        let said = plain(&scheduling.stderr());
        let waiting = said.matches("waiting for the controller program").count();
        assert_eq!(waiting, 1, "{why}: {said}");
        assert!(!said.contains("torngatd scheduling"), "{why}: {said}");
    };
    waits(&mut scheduling, "no socket");
    let stalled = n.seam().join("schedule");
    std::fs::create_dir_all(&stalled).unwrap();
    let silent = UnixListener::bind(stalled.join("seam.sock")).unwrap();
    waits(&mut scheduling, "a silent socket");
    drop((silent, liveness));
    std::fs::remove_dir_all(n.seam()).unwrap();

    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let controller = n.controller();
    let _serving = n.serve();
    let mut operators = n.operators();
    n.wait_operators(&mut operators);
    n.until("the scheduler's state", |r| {
        ["placing", "paused"].contains(&scheduler_of(r).0)
            && scheduler_of(r).1 != "scheduler_not_running"
    });
    controller.kill();
    let status = scheduling.exit_within(Duration::from_secs(30));
    assert!(!status.success(), "a clean exit is not started again");
}

/// S8-N4 (#144 S2-8c): a second scheduling program beside the one of the unit takes its liveness
/// call and, since #571 AS-3, its state's: the first ends with a failure and says why, so that two
/// never place side by side for long; the second goes on.
#[test]
fn a_scheduling_program_ends_once_another_took_its_liveness_call() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let _serving = n.serve();
    let mut operators = n.operators();
    n.wait_operators(&mut operators);
    let mut first = n.schedule();
    n.until("placing", |r| scheduler_of(r).0 == "placing");
    let mut second = n.schedule();
    let status = first.exit_within(Duration::from_secs(30));
    assert!(!status.success(), "a clean exit is not started again");
    let said = plain(&first.stderr());
    // Whichever of its two calls the second took first.
    let why = [TOOK_LIVENESS, TOOK_STATE];
    assert!(why.iter().any(|w| said.contains(w)), "{said}");
    n.until("placing by the second", |r| scheduler_of(r).0 == "placing");
    assert!(second.running(), "{}", second.stderr());
}

/// What a scheduling program says as it ends, once another took its liveness call, or its state's.
const TOOK_LIVENESS: &str = "another scheduling program took the liveness stream";
const TOOK_STATE: &str = "another scheduling program took the call of the scheduler's state";

/// S8-N4, #571 AS-3b: each of the two calls alone, taken by a client that makes no other, ends the
/// scheduling program with its own reason.
#[test]
fn each_of_a_scheduling_program_s_two_calls_taken_ends_it() {
    use torngat_seam::{client, heard};
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let mut serving = n.serve();
    n.wait_nodes(&mut serving);
    let mut operators = n.operators();
    n.wait_operators(&mut operators);
    let server_uid = rustix::process::geteuid().as_raw();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _in = rt.enter();
    let ends = |why: &str, other: &str, take: &dyn Fn()| {
        let mut first = n.schedule();
        n.until("placing", |r| scheduler_of(r).0 == "placing");
        take();
        let status = first.exit_within(Duration::from_secs(30));
        assert!(!status.success(), "a clean exit is not started again");
        let said = plain(&first.stderr());
        assert!(said.contains(why) && !said.contains(other), "{said}");
    };
    let listener = Mutex::new(None);
    ends(TOOK_LIVENESS, TOOK_STATE, &|| {
        let path = n.seam().join("heard").join(heard::SOCKET_NAME);
        let config = heard::Config { path, server_uid };
        *listener.lock().unwrap() = Some(heard::Listener::start(config));
    });
    drop(listener);
    ends(TOOK_STATE, TOOK_LIVENESS, &|| {
        let socket = torngat_seam::server::SOCKET_NAME;
        let config = client::Config {
            path: n.seam().join("schedule").join(socket),
            server_uid,
            caller: torngat_seam::Caller::Scheduling,
        };
        let client = rt.block_on(client::Client::connect(config)).unwrap();
        let state = torngat_seam::SchedulerStatusHandle::default();
        rt.spawn(async move { client.report_scheduler(state).await });
    });
}

/// E12, S8-N3 (#144 S2-8c): the customers' program killed (#571), and, once the leader led and heard
/// its nodes for more than a minute after it, the serving program (its table is then empty), then the
/// scheduling program: no node is written `offline` because of one, and placements come back.
#[test]
fn neither_client_program_killed_shows_a_node_offline() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    let mut worker = Worker::join(&rt, dir.path(), &n, "w1");
    n.until("placing", |r| scheduler_of(r).0 == "placing");
    let none_offline = |while_: Duration| {
        let end = Instant::now() + while_;
        while Instant::now() < end {
            if n.operators_up() {
                for node in ["n1", "w1"] {
                    let (s, r) = n.call("GET", &format!("/v1/platform/nodes/{node}"), None);
                    let state = r["status"]["reachability"]["state"].as_str();
                    assert!(s != 200 || state != Some("offline"), "{node}: {r}");
                }
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    };
    // The customers' program (#571), before the minute: nothing that hears or places waits for it.
    let others = |p: &Program| (p.controller.0.id(), p.serving.pid(), p.scheduling.pid());
    let (before, pid) = (others(&program), program.tenant.pid());
    program.tenant.kill();
    another(&program.tenant, pid);
    n.wait_api(&mut program);
    none_offline(torngat_controller::REACHABILITY_OFFLINE_AFTER + Duration::from_secs(6));
    assert_eq!(others(&program), before, "one ended with it");
    // The serving program first: the scheduling program has led for the minute then, so only the
    // stream's later opening keeps from `offline` a node that is not heard again for a while.
    worker.stop();
    let (scheduling, pid) = (program.scheduling.pid(), program.serving.pid());
    program.serving.kill();
    another(&program.serving, pid);
    n.wait_nodes(&mut program);
    none_offline(Duration::from_secs(8));
    worker.start(&rt);
    n.until("placing after the serving program", |r| {
        scheduler_of(r).0 == "placing"
    });
    assert_eq!(program.scheduling.pid(), scheduling, "it ended with it");

    let pid = program.scheduling.pid();
    program.scheduling.kill();
    another(&program.scheduling, pid);
    none_offline(Duration::from_secs(8));
    n.until("placing again", |r| scheduler_of(r).0 == "placing");
    ask_for(&n, 0..1);
    let end = Instant::now() + Duration::from_secs(60);
    while worker.runs(&rt).is_empty() {
        assert!(Instant::now() < end, "{}", program.scheduling.stderr());
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// #571: the customers' program started with no controller program waits: no listener, and nothing in
/// its directory. Beside one it makes its key and certificate and its empty uploads directory,
/// nothing else, and serves customers. It lives for one run of that program: killed, it ends with a
/// failure, its listeners closed, for its unit to start it again; told to stop, it ends with 0. One
/// that cannot have an address of its own (here another program's) ends too and names it.
#[test]
fn the_customers_program_waits_for_its_controller_program_and_opens_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut tenant = n.customers();
    let holds_only = |tenant: &mut Running, what: &[&str], why: &str| {
        assert!(tenant.running(), "{why}: {}", tenant.stderr());
        let files = |dir: &Path| {
            let files = std::fs::read_dir(dir).unwrap();
            let mut files: Vec<_> = files.map(|f| f.unwrap().file_name()).collect();
            files.sort();
            files
        };
        assert_eq!(files(&n.tenant_dir()), what, "{why}");
        if !what.is_empty() {
            let tls = files(&n.tenant_dir().join("tls"));
            assert_eq!(tls, ["api.key", "api.pem"], "{why}");
        }
    };
    until_said(&mut tenant, "waiting for the controller program");
    std::thread::sleep(Duration::from_secs(2));
    holds_only(&mut tenant, &[], "no socket");
    assert!(!plain(&tenant.stderr()).contains("connected"));
    assert!(!n.serves(), "a listener");

    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let controller = n.controller();
    until_said(&mut tenant, "customers' program: connected");
    std::thread::sleep(Duration::from_secs(2));
    holds_only(&mut tenant, &["tls", "uploads"], "connected");
    let uploads = n.tenant_dir().join("uploads");
    assert_eq!(std::fs::read_dir(uploads).unwrap().count(), 0);
    assert!(accept(&n.customers_apis()));
    controller.kill();
    let status = tenant.exit_within(Duration::from_secs(30));
    assert!(!status.success(), "a clean exit is not started again");
    assert!(!n.serves(), "a listener left");

    let controller = n.controller();
    let _taken = std::net::TcpListener::bind(&n.api.customers).unwrap();
    let mut tenant = n.customers();
    let status = tenant.exit_within(Duration::from_secs(60));
    assert!(!status.success(), "a clean exit is not started again");
    let said = plain(&tenant.stderr());
    assert!(
        said.contains(&format!("API on {}", n.api.customers)),
        "{said}"
    );
    controller.kill();

    let mut tenant = n.customers();
    until_said(&mut tenant, "waiting for the controller program");
    tenant.term();
    let status = tenant.exit_within(Duration::from_secs(8));
    assert!(status.success(), "{status}: {}", tenant.stderr());
}

/// #571: the customers' program killed on the leader, several times, touches no other program: each
/// goes on as the process it was, the operators' API, the control and the join endpoint answer all
/// along, and the term is what a run without a kill gives. Customers are answered again each time.
/// The controller program stopped leaves no socket of it.
#[test]
fn the_customers_program_killed_changes_no_term_and_stops_no_other_program() {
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
    let first = term_after(&n, served());
    let second = term_after(&n, served());
    let mut program = served();
    let others = |p: &Program| (p.controller.0.id(), p.serving.pid(), p.scheduling.pid());
    let before = others(&program);
    let socket = n.seam().join("tenant/seam.sock");
    assert!(socket.exists());
    for _ in 0..3 {
        // At work, not still starting.
        program.tenant.until_said("customers' program: connected");
        let pid = program.tenant.pid();
        program.tenant.kill();
        let end = Instant::now() + Duration::from_secs(30);
        while program.tenant.pid() == pid {
            assert!(Instant::now() < end, "{}", program.tenant.stderr());
            for endpoint in [&n.control, &n.join] {
                assert!(TcpStream::connect(endpoint).is_ok());
            }
            assert!(n.operators_up());
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    n.wait_api(&mut program);
    assert!(program.running(), "{}", program.stderr());
    assert_eq!(others(&program), before);
    n.until("active", |r| r["status"]["phase"] == "active");
    assert_eq!(
        term_after(&n, program) - second,
        second - first,
        "an election"
    );
    assert!(!socket.exists(), "left after the stop");
}

/// #571: the operators' program started with no controller program waits, with nothing in its
/// directory; told to stop, it ends with 0. Beside one it makes its key and certificate and its empty
/// uploads directory, nothing else, and serves operators, without the serving program; its controller
/// program killed, it ends with a failure, for its unit to start it again. A second one on its
/// directory is refused.
#[test]
fn the_operators_program_waits_for_its_controller_program_and_ends_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let files = |dir: &str| -> Vec<String> {
        let files = std::fs::read_dir(common::platform(&n.a).join(dir)).unwrap();
        let mut names: Vec<_> = files
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    let mut operators = n.operators();
    until_said(&mut operators, "waiting for the controller program");
    assert!(files("").is_empty(), "before its controller program");
    assert!(!n.serves());
    let second = n.operators().exit_within(Duration::from_secs(8));
    assert!(!second.success());
    operators.term();
    let status = operators.exit_within(Duration::from_secs(8));
    assert!(status.success(), "{status}: {}", operators.stderr());

    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let controller = n.controller();
    let mut operators = n.operators();
    until_said(&mut operators, "operators' program: connected");
    n.wait_operators(&mut operators);
    assert_eq!(files(""), ["tls", "uploads"]);
    assert_eq!(files("tls"), ["platform-api.key", "platform-api.pem"]);
    assert!(files("uploads").is_empty());
    assert_eq!(n.call("GET", "/v1/platform/nodes/n1", None).0, 200);
    assert!(!n.nodes_up() && !accept(&n.customers_apis()), "another's");
    controller.kill();
    let status = operators.exit_within(Duration::from_secs(30));
    assert!(!status.success(), "a clean exit is not started again");
    assert!(!n.serves(), "a listener left");
}

/// #571: the operators' program killed stops no other program: customers and nodes are served all
/// along, and operators again once it is started again. The controller program stopped leaves no
/// socket of it.
#[test]
fn the_operators_program_killed_stops_no_other_program() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    let others = |p: &Program| {
        let clients = [&p.serving, &p.scheduling, &p.tenant].map(Serving::pid);
        (p.controller.0.id(), clients)
    };
    let connected = "operators' program: connected";
    program.platform.until_said(connected);
    let before = others(&program);
    let socket = n.seam().join("platform/seam.sock");
    assert!(socket.exists());
    let pid = program.platform.pid();
    program.platform.kill();
    let end = Instant::now() + Duration::from_secs(30);
    while program.platform.pid() == pid {
        assert!(Instant::now() < end, "{}", program.platform.stderr());
        assert!(n.nodes_up() && accept(&n.customers_apis()));
        std::thread::sleep(Duration::from_millis(50));
    }
    program.platform.until_said(connected);
    n.wait_api(&mut program);
    assert!(program.running(), "{}", program.stderr());
    assert_eq!(others(&program), before);
    drop(program);
    assert!(!socket.exists(), "left after the stop");
}

/// #571: the local channel's two sockets on a member that runs the controller's services, each
/// served by its program and asked here as the other one would: the customers' program gives a
/// finished upload, and has removed by its start one whose image is gone; the serving program
/// looks up a console's instance itself. A program killed is asked again once it is back. The stop
/// leaves neither socket. (Who is admitted on a node: `image/test/hardening.sh`.)
#[test]
fn the_customers_and_the_serving_program_serve_each_other_s_socket() {
    use torngat_seam::channel::{CONSOLE_SOCKET, Config, UPLOADS_SOCKET, consoles, uploads};
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _in = rt.enter();
    let kept = torngat_uploads::Uploads::new(n.tenant_dir().join("uploads"));
    let data = b"an image".to_vec();
    let finished = |uid| {
        let checksum = torngat_api::image::Checksum::Sha256(torngat_pki::hex_sha256(&data));
        rt.block_on(async {
            kept.put_part(uid, 1, &data[..]).await.unwrap();
            kept.finish(uid, &checksum, 100).await.unwrap();
        });
        uploads::Recorded {
            image: uid,
            size: data.len() as u64,
            checksum,
        }
    };
    let gone = finished(uuid::Uuid::now_v7());
    // What a request left when the program ended in the middle of it: gone before the clean-up, which
    // alone would keep it beside an upload in progress.
    let left = n
        .tenant_dir()
        .join(format!("uploads/{}/1.left.tmp", gone.image));
    std::fs::write(&left, "half").unwrap();
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    let config = |dir: &str, name: &str| Config {
        path: n.seam().join(dir).join(name),
        server_uid: rustix::process::geteuid().as_raw(),
    };
    let theirs = config("uploads-tenant", UPLOADS_SOCKET);
    let ours = config("console", CONSOLE_SOCKET);
    let connected = "customers' program: connected";
    program.tenant.until_said(connected);
    assert!(!left.exists());
    let stderr = plain(&program.tenant.stderr());
    assert!(
        stderr.contains("temporary upload files removed"),
        "{stderr}"
    );
    // Its first clean-up is over: the next one is a minute away.
    let swept = || {
        let end = Instant::now() + Duration::from_secs(30);
        while !rt.block_on(kept.listing()).unwrap().is_empty() {
            assert!(Instant::now() < end, "an upload is kept");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    swept();

    let reader = uploads::Reader::new(&theirs);
    let read = |of: uploads::Recorded| {
        let turn = Arc::new(tokio::sync::Semaphore::new(1));
        rt.block_on(async {
            let mut reading = reader.read_in_turn(of, 0, 100, turn).unwrap();
            let first = reading.next().await.unwrap();
            assert!(first.is_err() || reading.next().await.is_none());
            first
        })
    };
    assert_eq!(read(finished(uuid::Uuid::now_v7())).unwrap(), data);
    let console = consoles::Client::new(&ours);
    let name = |s: &str| torngat_api::Name::new(s).unwrap();
    let asked = || {
        let of = consoles::InstancePath {
            org: name("acme"),
            project: name("web"),
            instance: name("none"),
            uid: None,
        };
        rt.block_on(console.output(&of, 100)).unwrap_err()
    };
    assert_eq!(asked(), consoles::Refused::NotFound);

    let pid = program.tenant.pid();
    program.tenant.kill();
    another(&program.tenant, pid);
    program.tenant.until_said(connected);
    swept();
    assert_eq!(read(finished(uuid::Uuid::now_v7())).unwrap(), data);
    assert_eq!(asked(), consoles::Refused::NotFound);
    assert!(theirs.path.exists() && ours.path.exists());
    term_after(&n, program);
    assert!(!theirs.path.exists() && !ours.path.exists(), "left");
}

/// #571: the same channel between the operators' program and the serving program, on sockets of its
/// own: the first gives a finished upload, the second looks up a console's instance itself and tells
/// what its node index holds. The stop leaves neither socket.
#[test]
fn the_operators_and_the_serving_program_serve_each_other_s_socket() {
    use torngat_seam::channel::{
        CONSOLE_SOCKET, Config, UPLOADS_SOCKET, consoles, on_nodes, uploads,
    };
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut program = n.program();
    n.wait_api(&mut program);
    let config = |dir: &str, name: &str| Config {
        path: n.seam().join(dir).join(name),
        server_uid: rustix::process::geteuid().as_raw(),
    };
    let theirs = config("uploads-platform", UPLOADS_SOCKET);
    let ours = config("console-platform", CONSOLE_SOCKET);
    let data = b"an image".to_vec();
    let of = uploads::Recorded {
        image: uuid::Uuid::now_v7(),
        size: data.len() as u64,
        checksum: torngat_api::image::Checksum::Sha256(torngat_pki::hex_sha256(&data)),
    };
    let asked = consoles::InstancePath {
        org: torngat_api::Name::new("system").unwrap(),
        project: torngat_api::Name::new("web").unwrap(),
        instance: torngat_api::Name::new("none").unwrap(),
        uid: None,
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let kept = torngat_uploads::Uploads::new(common::platform(&n.a).join("uploads"));
        kept.put_part(of.image, 1, &data[..]).await.unwrap();
        kept.finish(of.image, &of.checksum, 100).await.unwrap();
        let turn = Arc::new(tokio::sync::Semaphore::new(1));
        let reader = uploads::Reader::new(&theirs);
        let mut reading = reader.read_in_turn(of, 0, 100, turn).unwrap();
        assert_eq!(reading.next().await.unwrap().unwrap(), data);
        let client = consoles::Client::new(&ours);
        let refused = client.output(&asked, 100).await;
        assert_eq!(refused.unwrap_err(), consoles::Refused::NotFound);
        // The node index is told on this socket, and not on the customers'.
        let customers = config("console", CONSOLE_SOCKET);
        let customers = consoles::Client::new(&customers);
        for (client, told) in [(client, Some(Default::default())), (customers, None)] {
            let node = vec![torngat_api::Name::new("c1").unwrap()];
            let tells = on_nodes::Client::beside(&client).tells();
            assert_eq!(tells.on(node).await, told);
        }
    });
    term_after(&n, program);
    assert!(!theirs.path.exists() && !ours.path.exists(), "left");
}

/// The image that [`upload`] makes in a customer's project.
const UP: &str = "/v1/orgs/acme/projects/web/images/up";

/// Makes what `uri` names.
fn make(n: &Node, uri: &str, spec: serde_json::Value) {
    let (s, v) = n.call("POST", uri, Some(serde_json::json!({"spec": spec})));
    assert_eq!(s, 200, "{uri}: {v}");
}

/// Makes a pool of `worker`, for [`upload`], and waits until it is ready.
fn pool(n: &Node, worker: &Worker) {
    const GIB: u64 = 1 << 30;
    std::fs::create_dir_all(worker.root.join("pools/data")).unwrap();
    make(
        n,
        "/v1/platform/storagePools?storage_pool_id=data",
        serde_json::json!({"node": "w1", "driver": "lvm", "source": "data"}),
    );
    make(
        n,
        "/v1/platform/volumeTypes?volume_type_id=fast",
        serde_json::json!({"pools": ["data"]}),
    );
    let pool = eventually(n, "/v1/platform/storagePools/data", "ready", |p| {
        p["status"]["ready"] == true
    });
    assert!(
        pool["status"]["capacity_bytes"].as_u64() > Some(GIB),
        "{pool}"
    );
}

/// Makes the image `up` of a customer's project, which is there, or of the platform, on the [`pool`],
/// and sends its bytes, all in one part, not finished yet. How many they are.
fn upload(n: &Node, up: &str) -> usize {
    let disk: Vec<u8> = (0..3u32 << 20).map(|i| (i % 251) as u8).collect();
    let sha = torngat_pki::hex_sha256(&disk);
    make(
        n,
        &format!("{}?image_id=up", up.strip_suffix("/up").unwrap()),
        serde_json::json!({"source": {"checksum": {"sha256": sha}}, "volume_type": "fast"}),
    );
    let mut put = format!(
        "PUT {up}/upload/parts/1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        disk.len()
    )
    .into_bytes();
    put.extend(&disk);
    let got = n.exchange(&put);
    let got = String::from_utf8_lossy(&got).into_owned();
    assert!(got.starts_with("HTTP/1.1 200 OK"), "{got}");
    disk.len()
}

/// All of the bytes of [`upload`] are there: the image is to be imported.
fn finish_upload(n: &Node, up: &str) {
    let (s, v) = n.call("POST", &format!("{up}/upload:finish"), None);
    assert_eq!(s, 200, "{v}");
}

/// #571: an image of a customer's project, uploaded through the customers' API, and one of the
/// platform, through the operators', are each imported by a node: the bytes lie with the program that
/// took them, in its directory alone, and the node, which reaches only the serving program, reads them
/// through both. They go once the image is ready. The serving program keeps none.
#[test]
fn a_project_s_upload_is_read_by_a_node_through_the_customers_program() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let trusted = n.open_to_browsers();
    let mut program = n.program();
    n.wait_api(&mut program);
    n.gets_a_customer(&trusted);
    let worker = Worker::join(&rt, dir.path(), &n, "w1");
    let kept = |of: &Path| std::fs::read_dir(of.join("uploads")).unwrap().count();
    let (customers, operators) = (n.tenant_dir(), common::platform(&n.a));
    pool(&n, &worker);
    for (up, theirs, others) in [
        (UP, &customers, &operators),
        ("/v1/platform/images/up", &operators, &customers),
    ] {
        let size = upload(&n, up);
        assert_eq!((kept(theirs), kept(others)), (1, 0));
        finish_upload(&n, up);
        let image = eventually(&n, up, "imported", |i| i["status"]["phase"] == "ready");
        assert_eq!(image["status"]["size_bytes"], size, "{image}");
        let end = Instant::now() + Duration::from_secs(90);
        while kept(theirs) != 0 {
            assert!(Instant::now() < end, "the upload is kept");
            std::thread::sleep(Duration::from_millis(200));
        }
        assert_eq!(kept(others), 0);
    }
    assert!(!common::serving(&n.a).join("uploads").exists());
}

/// S8, S9 (#571): the customers' program killed with a finished upload in its directory, and a node
/// that begins to read it meanwhile (the serving program asks on that program's socket, on which
/// nobody answers): once the program runs again the same read is answered, and the image is ready.
#[test]
fn a_read_begun_before_the_customers_program_started_ends_with_a_ready_image() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let (mut serving, _scheduling) = (n.serve(), n.schedule());
    let trusted = n.open_to_browsers();
    let (tenant, mut operators) = (n.customers(), n.operators());
    n.wait_api(&mut operators);
    n.gets_a_customer(&trusted);
    let mut worker = Worker::join(&rt, dir.path(), &n, "w1");
    pool(&n, &worker);
    let size = upload(&n, UP);
    worker.stop();
    finish_upload(&n, UP);
    tenant.kill();

    // The test in the killed program's place: who connects is the serving program, for the node.
    let name = torngat_seam::channel::UPLOADS_SOCKET;
    let socket = n.seam().join("uploads-tenant").join(name);
    std::fs::remove_file(&socket).unwrap();
    let in_its_place = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660)).unwrap();
    in_its_place.set_nonblocking(true).unwrap();
    worker.start(&rt);
    let end = Instant::now() + Duration::from_secs(60);
    while let Err(e) = in_its_place.accept() {
        assert!(Instant::now() < end, "never asked: {e}");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(in_its_place);

    let mut tenant = n.customers();
    n.wait_api(&mut tenant);
    let image = eventually(&n, UP, "imported", |i| i["status"]["phase"] == "ready");
    assert_eq!(image["status"]["size_bytes"], size, "{image}");
    assert!(serving.running(), "{}", serving.stderr());
    let given_up = serving.stderr().contains("an upload could not be read");
    assert!(!given_up, "another read: {}", serving.stderr());
}

/// The instance of a customer whose console is opened.
const VM: &str = "/v1/orgs/acme/projects/web/instances/vm-0";

/// A console session of [`VM`], as the customer has it: a WebSocket.
struct Console {
    ws: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    /// What came after the answer's head: the frames of the server, which have no mask.
    shown: Vec<u8>,
}

impl Console {
    /// The session, or why there is none: the answer, or how the connection ended.
    fn open(n: &Node, ca: &[u8], mode: &str) -> Result<Self, String> {
        let at = (&n.api.customers, torngat_pki::API_NAME);
        Self::open_at(at, ca, n.customer.get().map(String::as_str), VM, mode)
    }

    /// The same of the instance `vm`, at a listener, with the name its server has, and a key.
    fn open_at(
        (api, name): (&String, &'static str),
        ca: &[u8],
        key: Option<&str>,
        vm: &str,
        mode: &str,
    ) -> Result<Self, String> {
        let tcp = TcpStream::connect(api).map_err(|e| e.to_string())?;
        tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut ws = common::tls_over(tcp, name, ca, key);
        let ask = format!(
            "GET {vm}/console?mode={mode} HTTP/1.1\r\nHost: x\r\n\
             Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        );
        ws.write_all(ask.as_bytes()).map_err(|e| e.to_string())?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            ws.read_exact(&mut byte).map_err(|e| e.to_string())?;
            head.extend(byte);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let shown = Vec::new();
        (head.starts_with("HTTP/1.1 101 "))
            .then_some(Self { ws, shown })
            .ok_or(head)
    }

    /// A session that may type, once it can be: within half a minute.
    fn opened(n: &Node, ca: &[u8]) -> Self {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            match Self::open(n, ca, "interactive") {
                Ok(console) => return console,
                Err(e) => assert!(Instant::now() < end, "no console: {e}"),
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Reads on: `false` at the end of the connection, however it ended.
    fn read(&mut self) -> bool {
        use std::io::ErrorKind::{TimedOut, WouldBlock};
        let mut buf = [0; 1024];
        match self.ws.read(&mut buf) {
            Ok(read) => {
                self.shown.extend(&buf[..read]);
                read != 0
            }
            Err(e) if matches!(e.kind(), TimedOut | WouldBlock) => {
                panic!("{e}: {}", String::from_utf8_lossy(&self.shown))
            }
            Err(_) => false,
        }
    }

    fn until_shown(&mut self, what: &str) {
        let has = |shown: &[u8]| shown.windows(what.len()).any(|w| w == what.as_bytes());
        while !has(&self.shown) {
            let open = self.read();
            let shown = String::from_utf8_lossy(&self.shown);
            assert!(open || has(&self.shown), "closed without {what}: {shown}");
        }
    }

    /// `text` in one binary message of a client, its mask zero.
    fn types(&mut self, text: &str) {
        let head = [0x82, 0x80 | u8::try_from(text.len()).unwrap(), 0, 0, 0, 0];
        self.ws
            .write_all(&[&head[..], text.as_bytes()].concat())
            .unwrap();
    }

    /// The client's close, without a code.
    fn closes(&mut self) {
        self.ws.write_all(&[0x88, 0x80, 0, 0, 0, 0]).unwrap();
    }

    /// Reads to the end of the connection: the code and the text of the close, if one came.
    fn end(mut self) -> Option<(u16, String)> {
        while self.read() {}
        let mut frames = &self.shown[..];
        while let [kind, len, rest @ ..] = frames {
            assert!(*len < 126, "a long frame");
            let (body, next) = rest.split_at_checked(usize::from(*len))?;
            if *kind == 0x88 {
                let (code, why) = body.split_first_chunk()?;
                let why = String::from_utf8_lossy(why).into_owned();
                return Some((u16::from_be_bytes(*code), why));
            }
            frames = next;
        }
        None
    }
}

/// #571: a console asked of the customers' program is served by the node through the serving
/// program, which alone has a link to it: the output, and a session, both ways. With the serving
/// program away the instance's console cannot be reached; customers are answered all the same. A
/// console ends when either program does: killed, the serving program has it closed with "open it
/// again" (1012), and it can be, for typing, once that program is back; so it can after the end of the
/// customers' program, as the node gave the one place for typing back each time. What a client typed
/// last before it left arrives.
#[test]
fn a_console_crosses_the_two_programs() {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let mut controller = n.controller();
    let serving = n.serve();
    let _scheduling = n.schedule();
    let trusted = n.open_to_browsers();
    let (mut tenant, mut operators) = (n.customers(), n.operators());
    n.wait_api(&mut operators);
    n.gets_a_customer(&trusted);
    let mut worker = Worker::join(&rt, dir.path(), &n, "w1");
    make_instance(&n, VM.strip_suffix("/vm-0").unwrap(), "vm-0");
    let vm = |of: &str| format!("{VM}{of}");
    let got = eventually(&n, &vm(""), "running", |i| {
        i["status"]["phase"] == "running"
    });
    let says = format!("console of {}", got["metadata"]["uid"].as_str().unwrap());

    let ca = std::fs::read(n.a.join("identity/ca.pem")).unwrap();
    let output = || {
        let ask = format!(
            "GET {} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            vm("/consoleOutput")
        );
        let got = n.exchange(ask.as_bytes());
        String::from_utf8_lossy(&got).into_owned()
    };
    let got = output();
    assert!(
        got.starts_with("HTTP/1.1 200 OK") && got.contains(&says),
        "{got}"
    );

    let at_work = |mut console: Console| {
        console.types("uname\r");
        console.until_shown("uname");
        console
    };
    let mut console = Console::opened(&n, &ca);
    console.until_shown(&says);
    let mut console = at_work(console);
    let second = Console::open(&n, &ca, "interactive").map(drop).unwrap_err();
    assert!(second.starts_with("HTTP/1.1 409 "), "{second}");
    // What was typed last, right before the client left, reaches the guest: a watcher sees it.
    let mut watcher = Console::open(&n, &ca, "watch").unwrap_or_else(|e| panic!("{e}"));
    console.types("last\r");
    console.closes();
    console.end();
    watcher.until_shown("last");
    let cut_off = "the console was cut off: open the session again";

    // The guest goes off: the node's own end. Its agent stops while the guest runs on: not that.
    let mut console = at_work(Console::opened(&n, &ca));
    console.types("poweroff");
    let by_the_node = "closed by the node".to_owned();
    assert_eq!(console.end(), Some((1000, by_the_node.clone())));
    assert_eq!(watcher.end(), Some((1000, by_the_node)));
    let console = at_work(Console::opened(&n, &ca));
    worker.stop();
    assert_eq!(console.end(), Some((1012, cut_off.to_owned())));
    worker.start(&rt);
    let console = at_work(Console::opened(&n, &ca));

    serving.kill();
    let got = output();
    assert!(got.starts_with("HTTP/1.1 503 "), "{got}");
    let (s, v) = n.call("GET", &vm(""), None);
    assert_eq!(s, 200, "{v}");
    assert_eq!(console.end(), Some((1012, cut_off.to_owned())));

    let _serving = n.serve();
    let console = at_work(Console::opened(&n, &ca));
    assert!(tenant.running(), "{}", tenant.stderr());
    tenant.kill();
    assert_eq!(console.end(), None, "a killed program says nothing");
    let mut tenant = n.customers();
    let console = at_work(Console::opened(&n, &ca));
    tenant.term();
    console.end();
    let status = tenant.exit_within(Duration::from_secs(8));
    assert!(status.success(), "{status}: {}", tenant.stderr());
    let cut = tenant.stderr().contains("the stop took too long");
    assert!(!cut, "the console held the stop: {}", tenant.stderr());

    // With the controller program both of the others end, each by itself.
    let _tenant = n.customers();
    let console = at_work(Console::opened(&n, &ca));
    assert!(controller.running(), "{}", controller.stderr());
    controller.term();
    let end = console.end();
    let again = end.as_ref().is_none_or(|(code, _)| *code == 1012);
    assert!(again, "{end:?}");
}

/// #571: the console of an instance of `system`, asked of the operators' program by an administrator,
/// crosses to the serving program and its node too: the output, and a session both ways.
#[test]
fn a_console_of_the_platform_s_organization_crosses_the_two_programs() {
    const WEB: &str = "/v1/orgs/system/projects/web/instances";
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    let mut serving = n.serve();
    let _scheduling = n.schedule();
    n.wait_nodes(&mut serving);
    let mut operators = n.operators();
    n.wait_operators(&mut operators);
    let _worker = Worker::join(&rt, dir.path(), &n, "w1");
    make(
        &n,
        "/v1/orgs/system/projects?project_id=web",
        serde_json::json!({}),
    );
    make_instance(&n, WEB, "vm-0");
    let vm = format!("{WEB}/vm-0");
    let got = eventually(&n, &vm, "running", |i| i["status"]["phase"] == "running");
    let says = format!("console of {}", got["metadata"]["uid"].as_str().unwrap());

    let ask = format!("GET {vm}/consoleOutput HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let got = String::from_utf8_lossy(&n.exchange(ask.as_bytes())).into_owned();
    assert!(
        got.starts_with("HTTP/1.1 200 OK") && got.contains(&says),
        "{got}"
    );
    let ca = std::fs::read(n.a.join("identity/ca.pem")).unwrap();
    let at = n.operators_apis()[0];
    let console = Console::open_at(at, &ca, Some(&KEY.0), &vm, "interactive");
    let mut console = console.unwrap_or_else(|e| panic!("{e}"));
    console.until_shown(&says);
    console.types("uname\r");
    console.until_shown("uname");
}

/// #571 (fails first: the start failed): a consoles' socket that cannot be bound is said, and the
/// serving program serves nodes, and the operators' consoles, without it. Once it can be (tried again every 30 s) it
/// is, by the same run (fails first: it stayed away until the program's next start).
#[test]
fn consoles_that_cannot_be_bound_do_not_stop_the_serving_program() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    std::fs::create_dir_all(n.seam()).unwrap();
    std::fs::write(n.seam().join("console"), "in its way").unwrap();
    let mut program = n.program();
    let pid = program.serving.pid();
    n.wait_api(&mut program);
    let said = "no consoles for the customers' program";
    program.serving.until_said(said);
    assert_eq!(program.serving.pid(), pid, "started again");

    std::fs::remove_file(n.seam().join("console")).unwrap();
    let name = torngat_seam::channel::CONSOLE_SOCKET;
    let socket = n.seam().join("console").join(name);
    let end = Instant::now() + Duration::from_secs(60);
    while !socket.exists() {
        assert!(Instant::now() < end, "never bound again");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(program.serving.pid(), pid, "started again");
    term_after(&n, program);
    assert!(!socket.exists(), "left");
}

/// #571, Q797 a: a controller whose customers' program never came, then came, then is held down, says
/// so on its own node once it lasted 30 s, with the `controller` role in `error`, and keeps the
/// lead: no other program ends and the operators' API answers. With the program back it is over by
/// itself.
#[test]
fn a_controller_without_its_customers_program_says_so_and_keeps_the_lead() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init_with(dir.path(), &["--roles", "controller"]));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let up = Instant::now();
    let mut controller = n.controller();
    let mut serving = n.serve();
    let mut scheduling = n.schedule();
    let mut operators = n.operators();
    n.wait_operators(&mut operators);
    let fault = |r: &serde_json::Value| r["status"]["member_fault"].clone();
    n.until("not running", |r| fault(r) == "customers_api_not_running");
    assert!(up.elapsed() > Duration::from_secs(29), "{:?}", up.elapsed());
    let record = n.record();
    assert!(record["status"]["member_fault_since"].is_string());
    let of = |r: &serde_json::Value| {
        let roles = r["status"]["roles"].as_array().unwrap();
        let of = roles.iter().find(|r| r["role"] == "controller").unwrap();
        of["health"].clone()
    };
    assert_eq!(of(&record)["state"], "error", "{record}");
    assert_eq!(of(&record)["reason"], "customers_api_not_running");
    assert_eq!(record["status"]["scheduler"]["state"], "placing");

    let mut tenant = n.customers();
    n.wait_up(&mut tenant, &n.customers_apis());
    n.until("serving", |r| fault(r).is_null());
    assert_eq!(of(&n.record())["state"], "ready");
    let gone = Instant::now();
    tenant.kill();
    n.until("away again", |r| fault(r) == "customers_api_not_running");
    assert!(gone.elapsed() > Duration::from_secs(29), "a restart shows");
    assert!(controller.running() && serving.running() && scheduling.running());
    assert!(!plain(&serving.stderr()).contains("no leader"));
}

/// Three controllers of one cluster, each a voter with what its agent and its programs need on disk.
/// Made on loopback, which `--peer-address` refuses: `n2` and `n3` join as plain nodes, then the
/// three stores are grown together in this process and each is given what a controller holds.
fn three_controllers(dir: &Path) -> [Node; 3] {
    use torngat_api::node::{MemberKind::Controller, MemberState::Voter};
    use torngat_store::{Key, Precondition::None as Any, Store};
    let n1 = Node::new(init_with(dir, &["--roles", "controller"]));
    let nodes = {
        let mut agent = n1.agent();
        n1.wait_socket(&mut agent);
        let mut program = n1.program();
        n1.wait_api(&mut program);
        n1.until("active", |r| r["status"]["phase"] == "active");
        let [n2, n3] = ["n2", "n3"].map(|n| Node::new(joined(dir, &n1, n)));
        [n1, n2, n3]
    };
    let from = common::ctl(&nodes[0].a);
    let ca = torngat_pki::Ca::load(&from.join("pki")).unwrap();
    let uid = torngat_store::ClusterUid::read(&from.join("store"));
    let uid = uid.unwrap().unwrap();
    let now = time::OffsetDateTime::now_utc();
    let mut rows = vec![(
        torngat_members::next_id_key().unwrap(),
        torngat_members::encode_next_id(4).unwrap(),
    )];
    for (id, n) in (1..).zip(&nodes) {
        let node = torngat_api::Name::new(format!("n{id}")).unwrap();
        let cert = std::fs::read(n.a.join("identity/node.pem")).unwrap();
        let cert = torngat_pki::pem_certs(&cert).unwrap().remove(0);
        let record = torngat_members::Record {
            node: node.clone(),
            kind: Controller,
            state: Voter,
            address: Some(common::free()),
            spki_sha256: torngat_pki::spki_sha256(&cert).unwrap(),
            since: now,
            keys_sent: Some(now),
        };
        rows.push((
            torngat_members::record_key(id).unwrap(),
            torngat_members::encode(&record).unwrap(),
        ));
        if id == 1 {
            continue;
        }
        // The cluster's keys, a peer key of its own, pinned, an empty store and its membership.
        let to = common::ctl(&n.a);
        for d in ["keys", "pki", "store", "member"] {
            use std::os::unix::fs::DirBuilderExt;
            let mut made = std::fs::DirBuilder::new();
            made.recursive(true).mode(0o700).create(to.join(d)).unwrap();
        }
        for f in ["keys/platform.key", "pki/ca.key", "pki/ca.pem"] {
            std::fs::copy(from.join(f), to.join(f)).unwrap();
        }
        let key = torngat_pki::ca::node_key().unwrap();
        let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
        let peer = ca.sign_peer(&node, &spki, now).unwrap();
        let pin = torngat_pki::spki_sha256(&peer.cert_der).unwrap();
        rows.push((
            torngat_members::peerkeys::pin_key(id).unwrap(),
            torngat_members::peerkeys::encode_pin(&pin).unwrap(),
        ));
        let file = to.join(format!("member/peer-{id}.key"));
        std::fs::write(&file, key.serialize_pem()).unwrap();
        let owner = std::os::unix::fs::PermissionsExt::from_mode(0o600);
        std::fs::set_permissions(&file, owner).unwrap();
        uid.create(&to.join("store")).unwrap();
        n.set_role("controller");
        n.edit_config(|cfg| {
            cfg["member"] = serde_json::json!({
                "version": 1, "id": id, "cluster": uid.to_string(), "kind": "controller"
            });
        });
    }
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let net = torngat_store::testnet::TestNet::default();
        let mut stores = Vec::new();
        for (id, n) in (1..).zip(&nodes) {
            let at = common::ctl(&n.a).join("store");
            let config = torngat_store::default_config();
            let s = Store::open(&at, id, config, net.factory(id)).await.unwrap();
            net.register(id, s.raft().clone());
            stores.push(s);
        }
        let s = &stores[0];
        let wait = s.raft().wait(Some(Duration::from_secs(30)));
        wait.current_leader(1, "leads").await.unwrap();
        for id in [2, 3] {
            let key = Key::new("platform", ["nodes", &format!("n{id}")]).unwrap();
            let node = s.get(&key).await.unwrap().unwrap().value;
            let mut node: serde_json::Value = serde_json::from_slice(&node).unwrap();
            node["spec"]["roles"] = serde_json::json!(["controller"]);
            node["status"]["phase"] = "active".into();
            rows.push((key, serde_json::to_vec(&node).unwrap()));
        }
        for (k, v) in rows {
            s.put(k, v, Any).await.unwrap();
        }
        for id in [2, 3] {
            let learner = torngat_store::Node::default();
            s.raft().add_learner(id, learner, true).await.unwrap();
        }
        let grown = s.change_voters_if([1, 2, 3].into(), s.membership().id);
        grown.await.unwrap();
        for s in &stores {
            s.shutdown().await.unwrap();
        }
    });
    nodes
}

/// Which of `of` leads: the one that answers. Another sends the administrator to it (307).
fn who_leads(nodes: &[Node; 3], of: &[usize]) -> usize {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let ask = |i: &usize| nodes[*i].call("GET", "/v1/platform/members", None);
        let said: Vec<_> = of.iter().map(ask).collect();
        let itself = |(i, (status, list)): (&usize, &(u16, serde_json::Value))| {
            *status == 200 && list["leader"] == i + 1
        };
        if let Some(at) = of.iter().zip(&said).position(itself) {
            return of[at];
        }
        assert!(Instant::now() < end, "no leader: {said:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// #558: a file of names that is wrong, or that cannot be read, stops browsers alone: the log says what
/// is wrong with it, and the customers' API serves programs.
#[test]
fn a_wrong_file_of_names_stops_browsers_alone() {
    let dir = tempfile::tempdir().unwrap();
    let n = Node::new(init(dir.path()));
    let mut agent = n.agent();
    n.wait_socket(&mut agent);
    let _controller = n.controller();
    n.open_to_browsers();
    let names = n.sites().join("names");
    let wrong = || std::fs::write(&names, "SIGN_IN=https://login.example/\n").unwrap();
    let unreadable = || {
        std::fs::remove_file(&names).unwrap();
        std::fs::create_dir(&names).unwrap();
    };
    let cases: [(&dyn Fn(), &str); 2] = [
        (&wrong, "names: line 1: SIGN_IN"),
        (&unreadable, "names: Is a directory"),
    ];
    for (put, says) in cases {
        put();
        let mut tenant = n.customers();
        n.wait_up(&mut tenant, &n.customers_apis());
        assert!(TcpStream::connect(&n.browsers).is_err(), "{says}");
        until_said(&mut tenant, says);
    }
}

/// #558: of three controllers the one that leads alone takes browsers. Its controller program hangs, so
/// another leads: its customers' program, which runs on, closes that listener with a connection that is
/// held open on it, and the new leader's opens.
#[test]
fn the_listener_for_browsers_moves_with_the_lead() {
    let dir = tempfile::tempdir().unwrap();
    let nodes = three_controllers(dir.path());
    let trusted: Vec<_> = nodes.iter().map(Node::open_to_browsers).collect();
    let mut agents: Vec<_> = nodes.iter().map(Node::agent).collect();
    for (n, agent) in nodes.iter().zip(&mut agents) {
        n.wait_socket(agent);
    }
    let mut programs: Vec<_> = nodes.iter().map(Node::program).collect();
    for (n, program) in nodes.iter().zip(&mut programs) {
        n.wait_api(program);
    }
    let first = who_leads(&nodes, &[0, 1, 2]);
    let open = |i: usize| TcpStream::connect(&nodes[i].browsers).ok();
    let opened = |i: usize| {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(tcp) = open(i) {
                return tcp;
            }
            assert!(
                Instant::now() < end,
                "never open: {}",
                programs[i].tenant.stderr()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    let ask = b"GET /v1/orgs/acme/whoami HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let asked = |i: usize| {
        let got = common::over(opened(i), BROWSERS_NAME, &trusted[i], None, ask);
        let got = String::from_utf8(got.unwrap()).unwrap();
        got[9..12].parse::<u16>().unwrap()
    };
    assert_eq!(asked(first), 401);
    let rest: Vec<_> = (0..3).filter(|i| *i != first).collect();
    assert!(rest.iter().all(|i| open(*i).is_none()), "another is open");

    let pid = i32::try_from(programs[first].controller.0.id()).unwrap();
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::STOP).unwrap();
    // The last connection that it took, with a request half sent, is closed well before the time that
    // such a request has. Looked at before who leads now is asked: it can be closed by then.
    let end = Instant::now() + Duration::from_secs(60);
    let mut held = None;
    while let Some(tcp) = open(first) {
        assert!(Instant::now() < end, "still open to browsers");
        let mut tls = common::tls_over(tcp, BROWSERS_NAME, &trusted[first], None);
        if tls.write_all(b"GET /v1").is_ok() {
            held = Some(tls);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let mut held = held.unwrap();
    let limit = Some(Duration::from_secs(5));
    held.sock.set_read_timeout(limit).unwrap();
    let ended = held.read(&mut [0; 64]);
    let still = |e: &std::io::Error| e.kind() == std::io::ErrorKind::WouldBlock;
    assert!(
        !ended.is_err_and(|e| still(&e)),
        "a connection is still open"
    );
    programs[first].tenant.until_said("closed to browsers");
    assert_eq!(asked(who_leads(&nodes, &rest)), 401);
    rustix::process::kill_process(pid, rustix::process::Signal::CONT).unwrap();
}

/// #571, Q797 a, what the administrator does (docs/admin/troubleshooting.md): of three controllers
/// the one that leads has no customers' program, says so, and keeps the lead until its agent and
/// its controller program are stopped. Then another leads, and its customers' API answers.
#[test]
fn a_controller_stopped_for_its_customers_program_leaves_the_lead_to_another() {
    let dir = tempfile::tempdir().unwrap();
    let nodes = three_controllers(dir.path());
    let trusted: Vec<_> = nodes.iter().map(Node::open_to_browsers).collect();
    let mut agents: Vec<_> = nodes.iter().map(|n| Some(n.agent())).collect();
    for (n, agent) in nodes.iter().zip(&mut agents) {
        n.wait_socket(agent.as_mut().unwrap());
    }
    let mut programs: Vec<_> = nodes.iter().map(|n| Some(n.program())).collect();
    for (n, program) in nodes.iter().zip(&mut programs) {
        n.wait_api(program.as_mut().unwrap());
    }
    let leads = |of: &[usize]| who_leads(&nodes, of);
    let first = leads(&[0, 1, 2]);
    let Program {
        tenant,
        platform,
        scheduling,
        serving,
        controller,
    } = programs[first].take().unwrap();
    drop(tenant);
    assert!(!accept(&nodes[first].customers_apis()));
    let uri = format!("/v1/platform/nodes/n{}", first + 1);
    eventually(&nodes[first], &uri, "not running", |r| {
        r["status"]["member_fault"] == "customers_api_not_running"
    });
    assert_eq!(leads(&[0, 1, 2]), first, "the lead moved");

    // `systemctl stop torngatd torngat-controller`.
    agents[first] = None;
    drop((platform, scheduling, serving, controller));
    let rest: Vec<_> = (0..3).filter(|i| *i != first).collect();
    let next = leads(&rest);
    let n = &nodes[next];
    // Made and read there, by a customer.
    n.gets_a_customer(&trusted[next]);
    let (status, web) = n.call("GET", "/v1/orgs/acme/projects/web", None);
    assert_eq!(status, 200, "{web}");
}

/// #571, S6-N5: `member reset` empties the operators' program's directory too, after the serving
/// program's and before the customers' program's. While it cannot, the command fails and names it.
#[test]
fn member_reset_empties_the_operators_directory() {
    let dir = tempfile::tempdir().unwrap();
    let n = served_then_stopped(dir.path());
    let theirs = common::platform(&n.a);
    let key = theirs.join("tls/platform-api.key");
    let held = std::fs::File::open(&theirs).unwrap();
    held.try_lock().unwrap();
    let (done, said) = member_reset(&n, &["--controller", &n.control]);
    let failed = "the operators' program's directory is not emptied";
    assert!(!done && said.contains(failed), "{said}");
    let unit = "torngat-controller-platform-wipe.service";
    assert!(said.contains(unit), "{said}");
    assert!(key.exists());
    assert_eq!(server_keys(&n), 0, "the serving program's goes first");
    let last = n.tenant_dir().join("tls/api.key");
    assert!(last.exists(), "the customers' program's goes last");
    held.unlock().unwrap();
    let (done, said) = member_reset(&n, &[]);
    assert!(done, "{said}");
    let removed = format!("Removed {}.", theirs.join("tls").display());
    assert!(said.contains(&removed), "{said}");
    assert!(!key.exists() && !last.exists());
}

/// #571, S6-N5: `member reset` empties the customers' program's directory too, after the serving
/// program's, and says so. While it cannot, the command fails and names that directory; run again
/// it finishes.
#[test]
fn member_reset_empties_the_customers_directory() {
    let dir = tempfile::tempdir().unwrap();
    let n = served_then_stopped(dir.path());
    let key = n.tenant_dir().join("tls/api.key");
    let reset = |args: &[&str]| member_reset(&n, args);
    let held = std::fs::File::open(n.tenant_dir()).unwrap();
    held.try_lock().unwrap();
    let (done, said) = reset(&["--controller", &n.control]);
    let failed = "the customers' program's directory is not emptied";
    assert!(!done && said.contains(failed), "{said}");
    assert!(
        said.contains("torngat-controller-tenant-wipe.service"),
        "{said}"
    );
    assert!(key.exists());
    assert_eq!(server_keys(&n), 0, "the serving program's goes first");
    held.unlock().unwrap();
    let (done, said) = reset(&[]);
    assert!(done, "{said}");
    let removed = format!("Removed {}.", n.tenant_dir().join("tls").display());
    assert!(said.contains(&removed), "{said}");
    assert_eq!(std::fs::read_dir(n.tenant_dir()).unwrap().count(), 0);
}
