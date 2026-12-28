//! What the guests of a node carry does not count for the memory of its metadata service: with more
//! of it than the service's unit may have, it answers as always. A test program of its own: it
//! measures its own memory.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use torngat_agent::metadata::{self, Guest, Index};
use torngat_api::guest::{MAX_SSH_KEYS, MAX_USER_DATA};
use torngat_proto::v1::GuestConfig;
use uuid::Uuid;

/// Loopback's addresses stand in for the client addresses.
fn address(i: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(Ipv4Addr::new(127, 1, 0, 1)) + i)
}

/// The largest user data, `i`'s own.
fn user_data(i: u32) -> String {
    let end = format!("guest {i}");
    "x".repeat(MAX_USER_DATA - end.len()) + &end
}

/// Writes `guests` instances with the largest keys and user data there can be, and their index:
/// about 320 KiB for each. Returns where the index is.
fn node(dir: &Path, guests: u32) -> PathBuf {
    let mut ports = BTreeMap::new();
    for i in 0..guests {
        let guest = Guest {
            uid: Uuid::from_u128(u128::from(i)),
            generation: 1,
        };
        let config = GuestConfig {
            ssh_keys: vec![format!("ssh-rsa {}", "A".repeat(8184)); MAX_SSH_KEYS],
            user_data: Some(user_data(i)),
            generation: 1,
        };
        let contents = metadata::contents(guest.uid, "vm", &config).unwrap();
        std::fs::write(dir.join(guest.file()), contents).unwrap();
        ports.insert(address(i), guest);
    }
    let index = dir.join("table.json");
    write_index(&index, &ports);
    index
}

fn write_index(index: &Path, ports: &BTreeMap<Ipv4Addr, Guest>) {
    let new = index.with_extension("new");
    std::fs::write(
        &new,
        serde_json::to_vec(&Index::new(ports.clone())).unwrap(),
    )
    .unwrap();
    std::fs::rename(new, index).unwrap();
}

/// Asks from address `i` for `file`.
fn ask(server: SocketAddr, i: u32, file: &str) -> TcpStream {
    use rustix::net::{AddressFamily, SocketType, bind, connect, socket};
    let s = socket(AddressFamily::INET, SocketType::STREAM, None).unwrap();
    bind(&s, &SocketAddr::from((address(i), 0))).unwrap();
    connect(&s, &server).unwrap();
    let mut s = TcpStream::from(s);
    write!(s, "GET /openstack/latest/{file} HTTP/1.1\r\n\r\n").unwrap();
    s
}

/// The user data of guest `i` is its own.
fn is_answered(server: SocketAddr, i: u32) {
    let mut got = Vec::new();
    ask(server, i, "user_data").read_to_end(&mut got).unwrap();
    let want = user_data(i);
    assert!(got.ends_with(want.as_bytes()), "guest {i}: {}", got.len());
}

/// As many connections as the service takes, from 32 guests, that ask for the most there is and read
/// nothing.
fn stalled(server: SocketAddr) -> Vec<TcpStream> {
    (0..256)
        .map(|n| ask(server, n % 32, "meta_data.json"))
        .collect()
}

fn free_port() -> SocketAddr {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    l.local_addr().unwrap()
}

fn wait_for(server: SocketAddr) {
    for _ in 0..100 {
        if TcpStream::connect(server).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("nothing listens on {server}");
}

/// This program's anonymous memory: not the files' pages, which are the system's.
fn anonymous() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("RssAnon:")).unwrap();
    line.split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<usize>()
        .unwrap()
        * 1024
}

#[test]
fn the_guests_data_is_not_held_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    // 200 MiB.
    let guests = 640;
    let index = node(dir.path(), guests);
    let server = free_port();
    let before = anonymous();
    let path = index.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(metadata::serve(server, &path)).unwrap();
    });
    wait_for(server);
    let held = stalled(server);
    std::thread::sleep(Duration::from_secs(1));
    let grown = anonymous().saturating_sub(before);
    // 256 times what the program holds of a request and an answer, 32 KiB, and the runtime.
    assert!(grown < 20 << 20, "{grown} bytes");
    drop(held);
    std::thread::sleep(Duration::from_millis(500));
    for i in 0..guests {
        is_answered(server, i);
    }
    let grown = anonymous().saturating_sub(before);
    assert!(grown < 20 << 20, "{grown} bytes");
}

/// The same under the unit's own limits, with twice as many instances and an index that changes all
/// the while. As root, or in the user's own systemd.
#[test]
#[ignore = "needs systemd and TORNGATD, the program's path"]
fn the_unit_s_limit_holds_whatever_the_guests_carry() {
    let exe = std::env::var("TORNGATD").unwrap();
    let root = rustix::process::geteuid().is_root();
    let user: &[&str] = if root { &[] } else { &["--user"] };
    let systemctl = |args: &[&str]| {
        let out = Command::new("systemctl").args(user).args(args).output();
        String::from_utf8(out.unwrap().stdout)
            .unwrap()
            .trim()
            .to_owned()
    };
    let unit = "torngat-meta-memory-test.service";
    systemctl(&["stop", unit]);
    systemctl(&["reset-failed", unit]);
    let dir = tempfile::tempdir().unwrap();
    // 640 MiB, five times the limit.
    let guests = 2048;
    let index = node(dir.path(), guests);
    let server = free_port();
    let limits = metadata::confinement().into_iter().filter(|p| {
        ["Memory", "Tasks", "CPUQuota"]
            .iter()
            .any(|l| p.starts_with(l))
    });
    let started = Command::new("systemd-run")
        .args(user)
        .args(["--quiet", "--unit", unit, "--property=MemorySwapMax=0"])
        .args(limits.map(|l| format!("--property={l}")))
        .args(["--", &exe, "metadata-server", "--listen"])
        .arg(server.to_string())
        .arg("--table")
        .arg(&index)
        .status()
        .unwrap();
    assert!(started.success());
    wait_for(server);
    let ports: BTreeMap<_, _> = (0..guests)
        .map(|i| {
            let uid = Uuid::from_u128(u128::from(i));
            (address(i), Guest { uid, generation: 1 })
        })
        .collect();
    for _ in 0..3 {
        let held = stalled(server);
        for _ in 0..20 {
            write_index(&index, &ports);
            std::thread::sleep(Duration::from_millis(100));
        }
        drop(held);
        std::thread::sleep(Duration::from_millis(500));
        for i in (0..guests).step_by(5) {
            is_answered(server, i);
        }
    }
    let cgroup = systemctl(&["show", "-P", "ControlGroup", unit]);
    let peak = std::fs::read_to_string(format!("/sys/fs/cgroup{cgroup}/memory.peak"));
    let (state, restarts) = (
        systemctl(&["show", "-P", "ActiveState", unit]),
        systemctl(&["show", "-P", "NRestarts", unit]),
    );
    systemctl(&["stop", unit]);
    println!(
        "peak {} MiB",
        peak.unwrap().trim().parse::<u64>().unwrap() >> 20
    );
    assert_eq!((state.as_str(), restarts.as_str()), ("active", "0"));
}
