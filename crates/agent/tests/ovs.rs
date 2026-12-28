//! The Open vSwitch datapath on a real bridge, with network namespaces as guests. Needs root,
//! Open vSwitch, iproute2 and dhcpcd:
//!
//! ```sh
//! sudo env PATH=/usr/sbin:/usr/bin:/sbin:/bin [TORNGATD=/path/to/torngatd] <test binary> --ignored --test-threads=1
//! ```
//!
//! With `TORNGATD`, the DHCP process runs as the agent runs it (a sandboxed unit, as the
//! `torngat-dhcp` user); without, in this test.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use serde_json::json;
use torngat_agent::metadata;
use torngat_agent::net::{self, Ovs, System};
use torngat_api::compute::Instance;
use torngat_api::network::{NodeEgress, NodeNetworks, mac_of};
use torngat_api::{Name, Scope};
use uuid::Uuid;

fn sh(cmd: &str) -> Result<String, String> {
    let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!("{cmd}: {}", String::from_utf8_lossy(&out.stderr)))
    }
}

fn ok(cmd: &str) -> String {
    sh(cmd).unwrap()
}

fn object<T: serde::de::DeserializeOwned>(
    name: &str,
    scope: &Scope,
    uid: Uuid,
    spec: serde_json::Value,
    status: serde_json::Value,
) -> T {
    serde_json::from_value(json!({
        "metadata": {"name": name, "scope": scope, "uid": uid, "generation": 1},
        "spec": spec, "status": status}))
    .unwrap()
}

/// A guest: a namespace with `eth0`, whose peer on the host is the instance's port.
struct Guest {
    ns: String,
    uid: Uuid,
}

impl Guest {
    fn new(ns: &str) -> Self {
        let uid = Uuid::now_v7();
        let port = net::port_name(uid, 0);
        let _ = sh(&format!("ip netns del {ns}"));
        ok(&format!("ip netns add {ns}"));
        ok(&format!(
            "ip link add {port} type veth peer name eth0 netns {ns}"
        ));
        ok(&format!(
            "ip -n {ns} link set eth0 address {} up && ip -n {ns} link set lo up && ip link set {port} up",
            mac_of(uid, 0)
        ));
        Guest { ns: ns.into(), uid }
    }

    fn run(&self, cmd: &str) -> Result<String, String> {
        sh(&format!("ip netns exec {} {cmd}", self.ns))
    }

    /// The address DHCP offers, without configuring it.
    fn dhcp(&self) -> Option<Ipv4Addr> {
        self.dhcp_value("new_ip_address")?.parse().ok()
    }

    /// One value of what DHCP offers (dhcpcd's names).
    fn dhcp_value(&self, key: &str) -> Option<String> {
        let out = self.run("dhcpcd -4 -1 -t 15 -T eth0").ok()?;
        out.lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(|v| v.trim_matches('\'').to_owned())
    }

    /// Whether a TCP connection to `to:port` is made, and from which address `outside` saw it.
    fn connects(&self, outside: &str, to: &str, port: u16) -> Option<String> {
        let script = format!(
            "import socket;s=socket.socket();s.setsockopt(1,2,1);s.bind(('{to}',{port}));s.listen();s.settimeout(8);c,a=s.accept();print(a[0])"
        );
        let listen = std::thread::spawn({
            let outside = outside.to_owned();
            move || sh(&format!("ip netns exec {outside} python3 -c \"{script}\""))
        });
        std::thread::sleep(Duration::from_millis(500));
        let _ = self.run(&format!("timeout 5 bash -c 'echo > /dev/tcp/{to}/{port}'"));
        listen.join().unwrap().ok().map(|s| s.trim().to_owned())
    }

    fn set(&self, addr: &str) {
        self.run(&format!("ip addr add {addr} dev eth0")).unwrap();
    }

    fn pings(&self, to: &str, from: Option<&str>) -> bool {
        let src = from.map(|f| format!("-I {f}")).unwrap_or_default();
        self.run(&format!("ping -c 1 -W 2 {src} {to}")).is_ok()
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = sh(&format!("ip netns del {}", self.ns));
        let _ = sh(&format!(
            "ovs-vsctl --if-exists del-port br-int {}",
            net::port_name(self.uid, 0)
        ));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, Open vSwitch, iproute2 and dhcpcd"]
async fn guests_get_their_address_and_only_it() {
    for user in [net::DHCP_USER, metadata::META_USER] {
        if sh(&format!("id -u {user}")).is_err() {
            ok(&format!(
                "useradd --system --no-create-home --shell /usr/sbin/nologin {user}"
            ));
        }
    }
    // One left by an earlier run would serve other leases.
    let _ = sh(&format!("systemctl stop {}", net::DHCP_UNIT));
    // Not under /tmp: the DHCP unit has its own.
    let dir = tempfile::TempDir::new_in("/run").unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    // As the agent's unit makes it.
    ok(&format!(
        "install -d -m 2750 -o root -g {} {}",
        metadata::META_USER,
        dir.path().join("meta").display()
    ));
    let leases = dir.path().join("leases.json");
    let exe = std::env::var_os("TORNGATD").map(PathBuf::from);
    let in_test = exe.is_none();
    let mut ovs = Ovs::new(
        System {
            leases: leases.clone(),
            metadata: dir.path().join("meta/table.json"),
        },
        exe,
    );

    let p = Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new("web").unwrap(),
    };
    let (lan, other) = (Uuid::now_v7(), Uuid::now_v7());
    let nets = NodeNetworks {
        egress: None,
        host_networks: vec![],
        provider_networks: vec![],
        networks: vec![
            object(
                "lan",
                &p,
                lan,
                json!({"private": {"cidr": "10.9.0.0/24"}}),
                json!({}),
            ),
            // Same range: two projects can have it; only the tags keep them apart.
            object(
                "other",
                &p,
                other,
                json!({"private": {"cidr": "10.9.0.0/24"}}),
                json!({}),
            ),
        ],
    };
    let (a, b, c) = (Guest::new("tg-a"), Guest::new("tg-b"), Guest::new("tg-c"));
    let inst = |g: &Guest, name: &str, net: Uuid, ip: &str| -> Instance {
        object(
            name,
            &p,
            g.uid,
            json!({"vcpus": 1, "memory_mib": 64}),
            json!({"interfaces": [{"network": name, "network_uid": net, "mac": mac_of(g.uid, 0), "ip": ip}]}),
        )
    };
    let instances = vec![
        inst(&a, "a", lan, "10.9.0.2"),
        inst(&b, "b", lan, "10.9.0.3"),
        inst(&c, "c", other, "10.9.0.4"),
    ];
    ovs.reconcile(&instances, &nets).await.unwrap();
    let server = in_test.then(|| {
        let leases = leases.clone();
        tokio::spawn(async move { torngat_agent::dhcp::serve(net::DHCP_PORT, &leases).await })
    });
    if !in_test {
        // Its user, and its sandbox.
        let user = ok(&format!(
            "systemctl show -p User --value {}",
            net::DHCP_UNIT
        ));
        assert_eq!(user.trim(), net::DHCP_USER);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Each gets its own address.
    assert_eq!(a.dhcp(), Some(Ipv4Addr::new(10, 9, 0, 2)));
    assert_eq!(b.dhcp(), Some(Ipv4Addr::new(10, 9, 0, 3)));
    assert_eq!(c.dhcp(), Some(Ipv4Addr::new(10, 9, 0, 4)));
    println!("ok: each guest gets its address by DHCP");

    a.set("10.9.0.2/24");
    b.set("10.9.0.3/24");
    c.set("10.9.0.4/24");
    assert!(a.pings("10.9.0.3", None), "a reaches b");
    assert!(
        !a.pings("10.9.0.4", None),
        "a must not reach c, on another network"
    );
    println!("ok: same network reached, another network not");

    // Another address, another MAC: dropped.
    a.set("10.9.0.9/24");
    assert!(!a.pings("10.9.0.3", Some("10.9.0.9")), "spoofed address");
    a.run("ip link set eth0 address 02:99:99:99:99:99").unwrap();
    assert!(!a.pings("10.9.0.3", None), "spoofed MAC");
    a.run(&format!("ip link set eth0 address {}", mac_of(a.uid, 0)))
        .unwrap();
    assert!(a.pings("10.9.0.3", None), "a back to its own");
    println!("ok: spoofed address and MAC dropped");

    // A DHCP server in a guest: its replies never reach the others.
    let flows = ok("ovs-ofctl dump-flows br-int");
    assert!(flows.contains("tp_src=67 actions=drop"), "{flows}");

    // b goes: its port leaves the bridge, a no longer gets answers meant for it.
    drop(b);
    ovs.reconcile(&instances[..1], &nets).await.unwrap();
    let ports = ok("ovs-vsctl list-ports br-int");
    assert!(
        !ports.contains(&net::port_name(instances[1].metadata.uid, 0)),
        "{ports}"
    );
    println!("ok: a removed instance's port is gone");

    if let Some(s) = server {
        s.abort();
    } else {
        let _ = sh(&format!("systemctl stop {}", net::DHCP_UNIT));
    }
    println!("PASS");
}

/// The outside: a namespace behind a veth that stands in for the node's provider uplink, with the
/// provider network's gateway and an address "on the internet".
struct Outside;

const UPLINK: &str = "tgup0";

impl Outside {
    fn new() -> Self {
        let _ = sh("ip netns del tg-wan");
        let _ = sh(&format!("ip link del {UPLINK}"));
        ok("ip netns add tg-wan");
        ok(&format!(
            "ip link add {UPLINK} type veth peer name wan0 netns tg-wan"
        ));
        ok("ip -n tg-wan link set lo up && ip -n tg-wan link set wan0 up");
        ok("ip -n tg-wan addr add 203.0.113.1/24 dev wan0");
        ok("ip -n tg-wan addr add 198.51.100.1/32 dev lo");
        Outside
    }
}

impl Drop for Outside {
    fn drop(&mut self) {
        let _ = sh("ip netns del tg-wan");
        let _ = sh(&format!("ovs-vsctl --if-exists del-port br-int {UPLINK}"));
        let _ = sh(&format!("ip link del {UPLINK}"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, Open vSwitch, nftables, iproute2, dhcpcd and python3"]
async fn private_networks_go_out_by_nat_and_provider_networks_directly() {
    for user in [net::DHCP_USER, metadata::META_USER] {
        if sh(&format!("id -u {user}")).is_err() {
            ok(&format!(
                "useradd --system --no-create-home --shell /usr/sbin/nologin {user}"
            ));
        }
    }
    let _ = sh(&format!("systemctl stop {}", net::DHCP_UNIT));
    let dir = tempfile::TempDir::new_in("/run").unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    // As the agent's unit makes it.
    ok(&format!(
        "install -d -m 2750 -o root -g {} {}",
        metadata::META_USER,
        dir.path().join("meta").display()
    ));
    let leases = dir.path().join("leases.json");
    let mut ovs = Ovs::new(
        System {
            leases: leases.clone(),
            metadata: dir.path().join("meta/table.json"),
        },
        None,
    );
    let _outside = Outside::new();

    let p = Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new("web").unwrap(),
    };
    let (lan, wan) = (Uuid::now_v7(), Uuid::now_v7());
    let pool = json!({"scope": "external", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1",
                      "first": "203.0.113.10", "last": "203.0.113.20"});
    let nets = NodeNetworks {
        egress: Some(NodeEgress {
            network: Name::new("public").unwrap(),
            ip: Ipv4Addr::new(203, 0, 113, 10),
        }),
        host_networks: vec![object(
            "n1-up",
            &Scope::Platform,
            Uuid::now_v7(),
            json!({"node": "n1", "uplink": UPLINK, "roles": ["provider"], "physnet": "physnet1"}),
            json!({}),
        )],
        provider_networks: vec![object(
            "public",
            &Scope::Platform,
            Uuid::now_v7(),
            json!({"physnet": "physnet1", "pool": pool, "tenants": true, "egress": true}),
            json!({}),
        )],
        networks: vec![
            object(
                "lan",
                &p,
                lan,
                json!({"private": {"cidr": "10.9.0.0/24"}}),
                json!({}),
            ),
            object(
                "wan",
                &p,
                wan,
                json!({"provider": {"network": "public"}}),
                json!({}),
            ),
        ],
    };
    let (a, d) = (Guest::new("tg-a"), Guest::new("tg-d"));
    let inst = |g: &Guest, name: &str, network: &str, net: Uuid, ip: &str| -> Instance {
        object(
            name,
            &p,
            g.uid,
            json!({"vcpus": 1, "memory_mib": 64}),
            json!({"interfaces": [{"network": network, "network_uid": net, "mac": mac_of(g.uid, 0), "ip": ip}]}),
        )
    };
    let instances = vec![
        inst(&a, "a", "lan", lan, "10.9.0.2"),
        inst(&d, "d", "wan", wan, "203.0.113.11"),
    ];
    ovs.reconcile(&instances, &nets).await.unwrap();
    let server = {
        let leases = leases.clone();
        tokio::spawn(async move { torngat_agent::dhcp::serve(net::DHCP_PORT, &leases).await })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;

    // A private network: its router is its gateway, and the internet sees the node's address.
    assert_eq!(a.dhcp(), Some(Ipv4Addr::new(10, 9, 0, 2)));
    assert_eq!(a.dhcp_value("new_routers").as_deref(), Some("10.9.0.1"));
    a.set("10.9.0.2/24");
    a.run("ip route add default via 10.9.0.1").unwrap();
    assert!(a.pings("10.9.0.1", None), "a reaches its router");
    assert!(a.pings("198.51.100.1", None), "a reaches the outside");
    assert_eq!(
        a.connects("tg-wan", "198.51.100.1", 8080).as_deref(),
        Some("203.0.113.10"),
        "seen from outside as the node's address"
    );
    println!("ok: a private network goes out by NAT, as the node's address");

    // Never the host's own networks.
    let host = ok("ip -j -4 addr show scope global");
    let v: serde_json::Value = serde_json::from_str(&host).unwrap();
    let host_ip = v
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|l| l["addr_info"].as_array().unwrap().clone())
        .find_map(|a| a["local"].as_str().map(str::to_owned))
        .filter(|ip| !ip.starts_with("203.0.113."));
    if let Some(h) = host_ip {
        assert!(!a.pings(&h, None), "a must not reach the host ({h})");
        println!("ok: the host's own addresses are out of reach");
    }

    // A provider network: its address directly, and the outside sees it.
    assert_eq!(d.dhcp(), Some(Ipv4Addr::new(203, 0, 113, 11)));
    assert_eq!(d.dhcp_value("new_routers").as_deref(), Some("203.0.113.1"));
    d.set("203.0.113.11/24");
    d.run("ip route add default via 203.0.113.1").unwrap();
    assert!(d.pings("203.0.113.1", None), "d reaches its gateway");
    assert_eq!(
        d.connects("tg-wan", "198.51.100.1", 8081).as_deref(),
        Some("203.0.113.11"),
        "seen from outside as itself"
    );
    println!("ok: a provider network gives its address directly");

    // Nothing left: routers, egress and uplink go.
    drop((a, d));
    ovs.reconcile(&[], &nets).await.unwrap();
    let left = ok("ip netns list");
    assert!(
        !left.contains("tgr-") && !left.contains("tg-egress"),
        "{left}"
    );
    let ports = ok("ovs-vsctl list-ports br-int");
    assert!(!ports.contains(UPLINK), "{ports}");
    println!("ok: routers, egress and uplink removed");
    server.abort();
    println!("PASS");
}
