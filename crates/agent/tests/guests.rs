//! Real guests on real networks: Debian cloud images booted by the QEMU runtime, with their
//! interfaces on the Open vSwitch datapath. One guest is on a private network and goes out by the
//! node's NAT, the other is on the provider network directly. Each gets its address by DHCP,
//! reaches its gateway and fetches a page from the internet by name.
//!
//! Needs root, systemd, QEMU, OVMF, /dev/kvm, Open vSwitch, nftables, iproute2, qemu-img and
//! cloud-localds, and a provider network that reaches the internet: a NIC of the host with no
//! address of the host on it (the uplink), on which the provider VLAN has a gateway.
//!
//! ```sh
//! sudo env PATH=/usr/sbin:/usr/bin:/sbin:/bin GUEST_IMAGE=debian-13-genericcloud-amd64.qcow2 \
//!   UPLINK=eth1 PROVIDER_VLAN=50 PROVIDER_CIDR=192.0.2.0/24 PROVIDER_GATEWAY=192.0.2.1 \
//!   PROVIDER_FIRST=192.0.2.10 [PROVIDER_DNS=9.9.9.9] <test binary> --ignored --test-threads=1
//! ```
//!
//! The node's NAT address is `PROVIDER_FIRST`, the provider guest's the one after it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::json;
use torngat_agent::net::{self, Ovs, System};
use torngat_agent::qemu::{QemuConfig, QemuRuntime, console_log};
use torngat_agent::{Disk, Runtime};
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

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("set {name} (see the top of this file)"))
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

/// A file as a block device, detached when dropped.
struct Loop(String, PathBuf);

impl Loop {
    fn new(file: &Path) -> Self {
        let dev = ok(&format!("losetup --find --show {}", file.display()));
        Self(dev.trim().to_owned(), file.to_owned())
    }

    fn disk(&self, boot: bool) -> Disk {
        Disk {
            volume: Uuid::now_v7(),
            path: self.0.clone().into(),
            boot,
            size: std::fs::metadata(&self.1).unwrap().len(),
        }
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = sh(&format!("losetup -d {}", self.0));
    }
}

/// What a guest reports on its console once it is up, by cloud-init.
const REPORT: &str = r#"#cloud-config
runcmd:
  - - sh
    - -c
    - |
      for i in $(seq 60); do ip -4 route show default | grep -q via && break; sleep 1; done
      a=$(ip -4 -o addr show scope global | awk '{print $4}' | head -n 1)
      g=$(ip -4 route show default | awk '{print $3}' | head -n 1)
      p=fail; ping -c 1 -W 3 "$g" >/dev/null 2>&1 && p=ok
      h=$(curl -sS -m 20 -o /dev/null -w '%{http_code}' http://deb.debian.org/debian/ 2>/dev/null || echo fail)
      echo "TGNET addr=$a gw=$g ping=$p http=$h" >/dev/ttyS0
"#;

const NETWORK: &str = "version: 2
ethernets:
  all:
    match: {name: \"en*\"}
    dhcp4: true
";

/// A guest's disks: its own copy of the image, and its cloud-init seed.
fn guest_disks(dir: &Path, raw: &Path, name: &str) -> (Loop, Loop) {
    let disk = dir.join(format!("{name}.raw"));
    ok(&format!(
        "cp --sparse=always {} {}",
        raw.display(),
        disk.display()
    ));
    let (user, meta, netcfg, seed) = (
        dir.join(format!("{name}.user")),
        dir.join(format!("{name}.meta")),
        dir.join(format!("{name}.net")),
        dir.join(format!("{name}.seed")),
    );
    std::fs::write(&user, REPORT).unwrap();
    std::fs::write(
        &meta,
        format!("instance-id: {}\nlocal-hostname: {name}\n", Uuid::now_v7()),
    )
    .unwrap();
    std::fs::write(&netcfg, NETWORK).unwrap();
    ok(&format!(
        "cloud-localds -N {} {} {} {}",
        netcfg.display(),
        seed.display(),
        user.display(),
        meta.display()
    ));
    (Loop::new(&disk), Loop::new(&seed))
}

/// The guest's report line, once it is on its console.
async fn report(uid: Uuid) -> Option<String> {
    for _ in 0..300 {
        let log = std::fs::read(console_log(uid)).unwrap_or_default();
        if let Some(l) = String::from_utf8_lossy(&log)
            .lines()
            .find(|l| l.contains("TGNET "))
        {
            return Some(l[l.find("TGNET ").unwrap()..].trim().to_owned());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs root, QEMU, KVM, Open vSwitch, a guest image and a provider network"]
async fn guests_reach_the_internet() {
    let image = env("GUEST_IMAGE");
    let uplink = env("UPLINK");
    let vlan: u16 = env("PROVIDER_VLAN").parse().unwrap();
    let cidr = env("PROVIDER_CIDR");
    let gateway = env("PROVIDER_GATEWAY");
    let first: Ipv4Addr = env("PROVIDER_FIRST").parse().unwrap();
    let dns = std::env::var("PROVIDER_DNS").unwrap_or_else(|_| "9.9.9.9".into());
    let direct = Ipv4Addr::from(u32::from(first) + 1);
    let last = Ipv4Addr::from(u32::from(first) + 9);

    if sh(&format!("id -u {}", net::DHCP_USER)).is_err() {
        ok(&format!(
            "useradd --system --no-create-home --shell /usr/sbin/nologin {}",
            net::DHCP_USER
        ));
    }
    let _ = sh(&format!("systemctl stop {}", net::DHCP_UNIT));
    let dir = tempfile::Builder::new()
        .prefix("torngat-guests")
        .tempdir_in("/var/tmp")
        .unwrap();
    let run = tempfile::TempDir::new_in("/run").unwrap();
    let leases = run.path().join("leases.json");
    let raw = dir.path().join("image.raw");
    ok(&format!(
        "qemu-img convert -O raw {image} {}",
        raw.display()
    ));
    let (a_disk, a_seed) = guest_disks(dir.path(), &raw, "a");
    let (d_disk, d_seed) = guest_disks(dir.path(), &raw, "d");

    let p = Scope::Project {
        org: Name::new("acme").unwrap(),
        project: Name::new("web").unwrap(),
    };
    let (lan, wan) = (Uuid::now_v7(), Uuid::now_v7());
    let pool = json!({"scope": "external", "cidr": cidr, "gateway": gateway,
                      "first": first, "last": last});
    let nets = NodeNetworks {
        egress: Some(NodeEgress {
            network: Name::new("public").unwrap(),
            ip: first,
        }),
        host_networks: vec![object(
            "n1-up",
            &Scope::Platform,
            Uuid::now_v7(),
            json!({"node": "n1", "uplink": uplink, "roles": ["provider"], "physnet": "physnet1"}),
            json!({}),
        )],
        provider_networks: vec![object(
            "public",
            &Scope::Platform,
            Uuid::now_v7(),
            json!({"physnet": "physnet1", "vlan": vlan, "pool": pool, "tenants": true,
                   "egress": true, "dns": [dns]}),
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
    let inst = |name: &str, network: &str, net: Uuid, ip: Ipv4Addr| -> Instance {
        let uid = Uuid::now_v7();
        object(
            name,
            &p,
            uid,
            json!({"vcpus": 1, "memory_mib": 768, "interfaces": [{"network": network}]}),
            json!({"interfaces": [{"network": network, "network_uid": net, "mac": mac_of(uid, 0), "ip": ip}]}),
        )
    };
    let a = inst("a", "lan", lan, Ipv4Addr::new(10, 9, 0, 2));
    let d = inst("d", "wan", wan, direct);
    let instances = vec![a.clone(), d.clone()];

    let rt = QemuRuntime::new(QemuConfig {
        stop_timeout: Duration::from_secs(20),
        ..Default::default()
    });
    rt.start(&a, &[a_disk.disk(true), a_seed.disk(false)])
        .await
        .unwrap();
    rt.start(&d, &[d_disk.disk(true), d_seed.disk(false)])
        .await
        .unwrap();
    // Their taps are there as long as QEMU runs.
    for i in [&a, &d] {
        let port = net::port_name(i.metadata.uid, 0);
        assert!(
            Path::new("/sys/class/net").join(&port).exists(),
            "no tap {port}"
        );
    }

    let mut ovs = Ovs::new(
        System {
            leases: leases.clone(),
        },
        None,
    );
    ovs.reconcile(&instances, &nets).await.unwrap();
    let server = {
        let leases = leases.clone();
        tokio::spawn(async move { torngat_agent::dhcp::serve(net::DHCP_PORT, &leases).await })
    };

    let (ra, rd) = (report(a.metadata.uid).await, report(d.metadata.uid).await);
    let stop = || async {
        for i in [&a, &d] {
            let _ = rt.stop(i.metadata.uid).await;
        }
    };
    let (Some(ra), Some(rd)) = (ra, rd) else {
        stop().await;
        panic!("no report on a console (see {})", dir.keep().display());
    };
    println!("a: {ra}");
    println!("d: {rd}");
    let a_ok = ra.starts_with("TGNET addr=10.9.0.2/24 gw=10.9.0.1 ping=ok http=200");
    let d_ok = rd.starts_with(&format!(
        "TGNET addr={direct}/{} gw={gateway} ping=ok http=200",
        cidr.split('/').nth(1).unwrap()
    ));
    if a_ok {
        println!("ok: a guest on a private network gets its address and goes out by NAT");
    }
    if d_ok {
        println!("ok: a guest on the provider network gets its address there and goes out");
    }

    // Stopped: their taps go with QEMU (also one made persistent, as a QEMU taken over by its
    // guest could), then their ports, routers, egress and uplink.
    let kept = net::port_name(a.metadata.uid, 1);
    ok(&format!("ip tuntap add dev {kept} mode tap"));
    stop().await;
    assert!(
        !Path::new("/sys/class/net").join(&kept).exists(),
        "persistent tap {kept} left"
    );
    server.abort();
    ovs.reconcile(&[], &nets).await.unwrap();
    for i in [&a, &d] {
        let port = net::port_name(i.metadata.uid, 0);
        assert!(
            !Path::new("/sys/class/net").join(&port).exists(),
            "tap {port} left"
        );
    }
    let left = ok("ip netns list");
    let ports = ok("ovs-vsctl list-ports br-int");
    assert!(
        !left.contains("tgr-") && !left.contains("tg-egress") && !ports.contains(&uplink),
        "{left} {ports}"
    );
    assert!(a_ok && d_ok, "a: {ra}; d: {rd}");
    println!("ok: taps, routers, egress and uplink gone");
    println!("PASS");
}
