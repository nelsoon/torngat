//! `torngatd new-admin-token`, with the real program: the old token refused and the new one taken
//! by a controller started again; the file's mode; nothing changed while `torngatd` runs, or
//! after an interrupted run.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

mod common;

fn torngatd(args: &[&str], data: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(args)
        .arg("--data")
        .arg(data)
        .output()
        .unwrap()
}

fn ok(o: Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

/// Refused: its standard error, which must say `why`.
fn refused(o: Output, why: &str) -> String {
    let e = String::from_utf8(o.stderr).unwrap();
    assert!(!o.status.success() && e.contains(why), "{e}");
    e
}

struct Running {
    child: Child,
    api: String,
    ca_pem: Vec<u8>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run(data: &Path) -> Running {
    let free = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string()
    };
    let (api, control, join, api_tls) = (free(), free(), free(), free());
    let child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["run", "--api", &api, "--control", &control, "--join", &join])
        .args(["--api-tls", &api_tls])
        .arg("--data")
        .arg(data)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let r = Running {
        child,
        api,
        ca_pem: std::fs::read(data.join("identity/ca.pem")).unwrap(),
    };
    let end = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(&r.api).is_err() {
        assert!(Instant::now() < end, "the API never came up");
        std::thread::sleep(Duration::from_millis(50));
    }
    r
}

impl Running {
    /// The status of a `GET /v1/version` with `token`.
    fn status(&self, token: &str) -> u16 {
        let request = format!(
            "GET /v1/version HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        let b = common::exchange(&self.api, &self.ca_pem, request.as_bytes());
        std::str::from_utf8(&b[9..12]).unwrap().parse().unwrap()
    }

    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn a_new_admin_token_replaces_the_old_one() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("c");
    ok(torngatd(
        &[
            "init",
            "--name",
            "n1",
            "--tpm",
            "optional",
            "--tpm-device",
            "none",
            "--allow-unsealed-root",
        ],
        &data,
    ));
    let file = data.join("admin-token");
    let next = data.join("admin-token.new");
    let old = std::fs::read_to_string(&file).unwrap();

    // While torngatd runs (it holds the state directory, and the store): refused, nothing
    // changed.
    let r = run(&data);
    assert_eq!(r.status(&old), 200);
    refused(
        torngatd(&["new-admin-token"], &data),
        "torngatd is running on this state directory (stop it first)",
    );
    assert!(
        std::fs::read_to_string(&file).unwrap() == old,
        "the token file changed"
    );
    assert!(!next.exists());
    assert_eq!(r.status(&old), 200);
    r.stop();

    // A file left by a run cut off before its store write: refused with what to do, nothing
    // changed. As it says: the new file's token is tried, it is refused, so the file goes.
    std::fs::write(&next, "left over").unwrap();
    let e = refused(
        torngatd(&["new-admin-token"], &data),
        "an earlier new-admin-token was interrupted",
    );
    assert!(
        e.contains("try the token in") && e.contains("admin-token.new"),
        "{e}"
    );
    assert!(
        std::fs::read_to_string(&file).unwrap() == old,
        "the token file changed"
    );
    assert_eq!(std::fs::read_to_string(&next).unwrap(), "left over");
    let r = run(&data);
    assert_eq!(r.status(&std::fs::read_to_string(&next).unwrap()), 401);
    std::fs::remove_file(&next).unwrap();
    assert_eq!(r.status(&old), 200);
    r.stop();

    // Stopped: a new token, in the same file, 0600; the old one is refused from then on.
    let said = ok(torngatd(&["new-admin-token"], &data));
    let new = std::fs::read_to_string(&file).unwrap();
    assert!(new != old, "the token was not replaced");
    assert_eq!(new.len(), 64, "32 random bytes, in hex");
    assert!(said.contains(&file.display().to_string()), "{said}");
    assert!(
        !said.contains(&new) && !said.contains(&old),
        "the token is never printed"
    );
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!next.exists());
    let r = run(&data);
    assert_eq!(r.status(&old), 401);
    assert_eq!(r.status(&new), 200);
    r.stop();

    // A run cut off after its store write, before the rename: the store checks the new token,
    // which is only in admin-token.new (made here from the run above by moving the files back).
    std::fs::rename(&file, &next).unwrap();
    std::fs::write(&file, &old).unwrap();
    refused(
        torngatd(&["new-admin-token"], &data),
        "an earlier new-admin-token was interrupted",
    );
    // As it says: the new file's token is tried, it is taken, so it is moved into place.
    let r = run(&data);
    assert_eq!(r.status(&std::fs::read_to_string(&next).unwrap()), 200);
    std::fs::rename(&next, &file).unwrap();
    assert_eq!(r.status(&std::fs::read_to_string(&file).unwrap()), 200);
    assert_eq!(r.status(&old), 401);
    r.stop();
}
