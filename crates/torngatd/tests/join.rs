//! `torngatd join` with the real programs: one join at a time on a node's state directory (#227).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

mod common;

/// A `torngatd` process stopped when dropped, unless it has ended (a failed assertion leaves
/// none behind).
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            common::stop(&mut self.0);
        }
    }
}

/// `torngatd join` of `n2` on `data`, at the join port `join` and the control port `control`.
fn join(data: &Path, join: u16, control: u16, token_file: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"));
    c.args(["join", "--controller", "127.0.0.1", "--name", "n2"])
        .args(["--join-port", &join.to_string()])
        .args(["--control-port", &control.to_string()])
        .arg("--token-file")
        .arg(token_file)
        .args(["--tpm", "off", "--allow-unsealed-root", "--data"])
        .arg(data)
        .stdin(Stdio::null());
    c
}

/// Every file under `dir` and its content.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut all = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                all.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    all
}

/// A TCP relay to `to` on a port of its own: it holds the first connection until `go` is sent,
/// says on the channel it returns when that connection came, then relays every connection.
fn held_relay(to: std::net::SocketAddr, go: mpsc::Receiver<()>) -> (u16, mpsc::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (came, arrived) = mpsc::channel();
    std::thread::spawn(move || {
        let mut first = true;
        for conn in listener.incoming() {
            let Ok(conn) = conn else { return };
            if first {
                first = false;
                let _ = came.send(());
                if go.recv().is_err() {
                    return;
                }
            }
            let Ok(up) = TcpStream::connect(to) else {
                return;
            };
            for (mut from, mut into) in [
                (conn.try_clone().unwrap(), up.try_clone().unwrap()),
                (up, conn),
            ] {
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut into);
                    let _ = into.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    (port, arrived)
}

/// A `torngatd join` on `b` that holds the state directory and waits on a relay that never lets
/// it through (no controller is needed), until dropped. `dir` holds its token.
struct HeldJoin {
    _join: Running,
    _go: mpsc::Sender<()>,
}

fn held_join(dir: &Path, b: &Path) -> HeldJoin {
    let ca = torngat_pki::Ca::generate().unwrap();
    let token = dir.join("token");
    let encoded = torngat_pki::JoinToken::generate()
        .unwrap()
        .encode(&ca.hash());
    std::fs::write(&token, encoded.as_bytes()).unwrap();
    let (go, held) = mpsc::channel();
    let (relay, arrived) = held_relay(common::free(), held);
    let mut joining = Running(
        join(b, relay, 1, &token)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let end = Instant::now() + Duration::from_secs(30);
    while let Err(e) = arrived.recv_timeout(Duration::from_millis(50)) {
        assert_eq!(e, mpsc::RecvTimeoutError::Timeout, "the relay ended");
        assert!(
            joining.0.try_wait().unwrap().is_none(),
            "the join ended before it reached the relay"
        );
        assert!(Instant::now() < end, "the join never reached the relay");
    }
    HeldJoin {
        _join: joining,
        _go: go,
    }
}

/// `args` (a `torngatd` command on the state directory `b`) is refused at once while a join holds
/// `b`: busy (exit 75), with the message of a node's state directory, which names a join, and
/// nothing written in `b` or in the controller's directory beside it.
fn refused_as_busy(args: &[&str], b: &Path) {
    let before = files(b);
    let out = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(args)
        .arg("--data")
        .arg(b)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(75), "{args:?}: {said}");
    assert!(
        said.contains(
            "torngatd is running on this state directory (stop it first: `systemctl stop \
             torngatd torngat-controller`), or a torngatd join is (wait for it to end)"
        ),
        "{args:?}: {said}"
    );
    assert_eq!(files(b), before, "{args:?} wrote in the state directory");
    assert!(
        !common::ctl(b).exists(),
        "{args:?} made the controller's directory"
    );
}

/// `torngatd run` on a state directory while a join holds it is refused at once, as busy (exit
/// 75), with the message the daemon and the offline commands share, which names a join too; it
/// writes nothing.
#[test]
fn run_is_refused_while_a_join_holds_the_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let b = dir.path().join("b");
    let _join = held_join(dir.path(), &b);
    refused_as_busy(&["run"], &b);
}

/// `torngatd init` and `torngatd restore` on a state directory while a join holds it stop at once
/// as busy (exit 75) and write nothing (owner's decision Q219 a): before their check for a
/// partial setup, which the join's `identity/` would fail.
#[test]
fn init_and_restore_are_refused_as_busy_while_a_join_holds_the_state_directory() {
    let dir = tempfile::tempdir().unwrap();
    let b = dir.path().join("b");
    let _join = held_join(dir.path(), &b);
    let (_, fp) = common::admin_key();
    let init = common::halves(&[
        "init",
        "--admin-key",
        &fp,
        "--name",
        "n2",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ]);
    refused_as_busy(&init, &b);
    let backup = dir.path().join("no-backup");
    let restore = common::halves(&[
        "restore",
        "--backup",
        backup.to_str().unwrap(),
        "--admin-key",
        &fp,
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ]);
    refused_as_busy(&restore, &b);
}

/// Two joins at once on one state directory: the second is refused at once, as busy (exit 75),
/// and writes nothing; the first completes, with the certificate of the key it saved.
#[test]
fn a_second_join_on_one_state_directory_is_refused_and_the_first_completes() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let (_, fp) = common::admin_key();
    let out = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(common::halves(&[
            "init",
            "--admin-key",
            &fp,
            "--name",
            "n1",
            "--tpm",
            "optional",
            "--tpm-device",
            "none",
            "--allow-unsealed-root",
        ]))
        .arg("--data")
        .arg(&a)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (api, control, join_at, api_tls) = (
        common::Apis::free(),
        common::free(),
        common::free(),
        common::free(),
    );
    let _controller = Running(
        Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args(["run", "--controller-child", "--data"])
            .arg(&a)
            .args(["--api", &api.customers, "--platform-api", &api.operators])
            .args(["--control", &control.to_string()])
            .args([
                "--join",
                &join_at.to_string(),
                "--api-tls",
                &api_tls.to_string(),
            ])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let end = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(join_at).is_err() {
        assert!(Instant::now() < end, "the join endpoint never came up");
        std::thread::sleep(Duration::from_millis(50));
    }
    let token = a.join("join-token");

    // The first join reaches the controller through a relay that holds its connection.
    let (go, held) = mpsc::channel();
    let (relay, arrived) = held_relay(join_at, held);
    let mut first = Running(
        join(&b, relay, control.port(), &token)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let end = Instant::now() + Duration::from_secs(30);
    while let Err(e) = arrived.recv_timeout(Duration::from_millis(50)) {
        assert_eq!(e, mpsc::RecvTimeoutError::Timeout, "the relay ended");
        assert!(
            first.0.try_wait().unwrap().is_none(),
            "the first join ended before it reached the controller"
        );
        assert!(
            Instant::now() < end,
            "the first join never reached the relay"
        );
    }

    // The second, straight to the controller, while the first waits there.
    let before = files(&b);
    let second = join(&b, join_at.port(), control.port(), &token)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&second.stderr);
    assert_eq!(second.status.code(), Some(75), "{said}");
    assert!(
        said.contains(
            "another torngatd join (or torngatd) holds this state directory: wait for it to end"
        ),
        "{said}"
    );
    assert!(!said.contains("systemctl"), "{said}");
    // Let the first go now: it waits in its TLS handshake, which the agent bounds at 10 s
    // (`TIMEOUT` in `crates/agent/src/join.rs`), so all since it reached the relay must fit in
    // that. The directory is read once before: the first join writes there as soon as it goes on.
    let after = files(&b);
    go.send(()).unwrap();
    assert_eq!(after, before, "the second join wrote nothing");

    // The first goes on and completes, with the key it saved.
    let end = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(s) = first.0.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < end, "the first join never ended");
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut err = String::new();
    std::io::Read::read_to_string(&mut first.0.stderr.take().unwrap(), &mut err).unwrap();
    assert!(status.success(), "{err}");
    assert!(b.join("node.json").is_file());
    let key = std::fs::read_to_string(b.join("identity/node.key")).unwrap();
    let csr = torngat_pki::ca::node_csr(&torngat_pki::ca::parse_node_key(&key).unwrap()).unwrap();
    let chain = std::fs::read(b.join("identity/node.pem")).unwrap();
    let leaf = torngat_pki::pem_certs(&chain).unwrap().remove(0);
    assert_eq!(
        torngat_pki::spki_sha256(&leaf).unwrap(),
        torngat_pki::ca::csr_spki_sha256(&csr).unwrap(),
        "the certificate is for the saved key"
    );
}
