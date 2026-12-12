//! The agent enters a network namespace of `ip netns` itself, not through `ip netns exec` (#144,
//! Q72 a): `nft` and the sysctls act in that namespace and nowhere else. Needs root, iproute2 and
//! nftables:
//!
//! ```sh
//! sudo env PATH=/usr/sbin:/usr/bin:/sbin:/bin <test binary> --ignored --test-threads=1
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

use torngat_agent::net::{Host, System};

fn sh(cmd: &str) -> String {
    let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
    assert!(
        out.status.success(),
        "{cmd}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A namespace of `ip netns`, removed when dropped.
struct Ns(&'static str);

impl Ns {
    fn new(name: &'static str) -> Self {
        let _ = Command::new("ip").args(["netns", "del", name]).status();
        sh(&format!("ip netns add {name}"));
        Self(name)
    }
}

impl Drop for Ns {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["netns", "del", self.0]).status();
    }
}

fn own_net_ns() -> std::path::PathBuf {
    std::fs::read_link("/proc/thread-self/ns/net").unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root, iproute2 and nftables"]
async fn nft_and_sysctls_act_in_the_namespace_only() {
    let ns = Ns::new("tg-test-setns");
    let host = System::default();
    let before = own_net_ns();
    let host_forward = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap();
    let host_port =
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start").unwrap();

    // The child runs in the namespace: its own view of its namespace is the namespace's.
    let seen = host
        .run_in(ns.0, "/usr/bin/readlink", &["/proc/self/ns/net"], None)
        .await
        .unwrap();
    let want = sh(&format!(
        "ip netns exec {} readlink /proc/self/ns/net",
        ns.0
    ));
    assert_eq!(seen.trim(), want.trim());
    assert_ne!(std::path::Path::new(seen.trim()), before);

    // `ip` without `-n` acts in the namespace (Q157 a).
    host.run_in(ns.0, "/usr/sbin/ip", &["link", "set", "lo", "up"], None)
        .await
        .unwrap();
    let lo = sh(&format!("ip netns exec {} ip -o link show lo", ns.0));
    assert!(lo.contains("UP"), "{lo}");

    // Rules on stdin land in the namespace, not on the host.
    let rules = "table inet tg_test_setns {\n  chain c {\n    type filter hook input priority 0; policy accept;\n  }\n}\n";
    host.run_in(ns.0, "/usr/sbin/nft", &["-f", "-"], Some(rules.as_bytes()))
        .await
        .unwrap();
    let inside = sh(&format!("ip netns exec {} nft list tables", ns.0));
    assert!(inside.contains("tg_test_setns"), "{inside}");
    assert!(!sh("nft list tables").contains("tg_test_setns"));

    // Sysctls are written in the namespace; the host's stay as they were.
    let other = if host_port.trim() == "80" { "81" } else { "80" };
    host.sysctl_in(
        ns.0,
        &[
            ("ipv4/ip_forward", "1"),
            ("ipv4/ip_unprivileged_port_start", other),
        ],
    )
    .await
    .unwrap();
    let read = |key: &str| sh(&format!("ip netns exec {} cat /proc/sys/net/{key}", ns.0));
    assert_eq!(read("ipv4/ip_forward").trim(), "1");
    assert_eq!(read("ipv4/ip_unprivileged_port_start").trim(), other);
    assert_eq!(
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap(),
        host_forward
    );
    assert_eq!(
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start").unwrap(),
        host_port
    );

    // A failing program's error names the namespace and the program.
    let e = host
        .run_in(ns.0, "/usr/sbin/nft", &["-f", "-"], Some(b"not nft"))
        .await
        .unwrap_err();
    assert!(e.contains(ns.0) && e.contains("/usr/sbin/nft"), "{e}");

    // No thread of the test, this one included, was left in the namespace.
    assert_eq!(own_net_ns(), before);
    for task in std::fs::read_dir("/proc/self/task").unwrap() {
        let task = task.unwrap().path();
        assert_eq!(std::fs::read_link(task.join("ns/net")).unwrap(), before);
    }
}
