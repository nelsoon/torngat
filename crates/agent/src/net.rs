//! The node's datapath for instance networks: Open vSwitch, driven by `ovs-vsctl` and `ovs-ofctl`.
//!
//! - One bridge, `br-int`, in secure fail mode: only our flows forward.
//! - Each network on the node gets a VLAN tag on it, chosen here and kept on its ports
//!   (`external_ids:torngat-network`), so a restarted agent finds the same tags.
//! - An instance interface is an access port of its network's tag. Its flows let out only its
//!   own MAC, its own address and ARP for it; DHCP requests go to the DHCP port, whatever their
//!   destination; DHCP replies, IPv6 and everything else from it are dropped. Normal switching,
//!   which keeps tags apart, does the rest.
//! - The DHCP port is a tap that a sandboxed process answers on ([`crate::dhcp::serve`]), with
//!   the leases this writes for it. It is a trunk, out of flooding: it gets only what the flows
//!   send it, and only its replies to an instance's MAC on that instance's tag go back.
//!
//! - A network's tag is its segment's: a private network's own, or its provider network's (two
//!   project networks on one provider network are one segment). A provider network keeps its
//!   VLAN as its tag; its host network's uplink is a trunk port for those VLANs (the native VLAN
//!   for an untagged one). An uplink with an IPv4 address of the host is never taken: it may be
//!   how the node reaches the controller.
//! - Routers and the egress ([`crate::router`]) have legs on the bridge, switched normally.
//!
//! Instance interfaces are made elsewhere (QEMU's taps); this puts those that exist on the bridge.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;

use tonic::transport::Channel;
use torngat_api::compute::Instance;
use torngat_api::network::{
    Cidr, NetworkSpec, NodeNetworks, ProviderNetwork, TrafficRole, parse_mac,
};
use torngat_proto::v1::GuestConfig;
use torngat_proto::v1::control_client::ControlClient;
use uuid::Uuid;

use crate::dhcp::{self, PortLease};
use crate::metadata::{self, Guest, Guests, Index};
use crate::router::{self, Egress, Router};

pub const BRIDGE: &str = "br-int";
pub const DHCP_PORT: &str = "tg-dhcp";
/// The user the DHCP process runs as, and owns its tap.
pub const DHCP_USER: &str = "torngat-dhcp";
pub const DHCP_UNIT: &str = "torngat-dhcp.service";
const NETWORK_KEY: &str = "torngat-network";
const UPLINK_KEY: &str = "torngat-uplink";
/// An instance port's client number for the metadata service ([`metadata::client`]).
const META_KEY: &str = "torngat-meta";
const VSCTL: &str = "/usr/bin/ovs-vsctl";
const OFCTL: &str = "/usr/bin/ovs-ofctl";
pub(crate) const IP: &str = "/usr/sbin/ip";
const SYSCTL: &str = "/usr/sbin/sysctl";
/// How long a command may take.
const COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The host interface of an instance's `i`th interface: "tgi", 10 hex digits of the instance uid
/// (its random end, as in its MACs), the index. 14 characters, under IFNAMSIZ.
pub fn port_name(instance: Uuid, i: usize) -> String {
    let b = instance.as_bytes();
    format!(
        "tgi{:02x}{:02x}{:02x}{:02x}{:02x}{:x}",
        b[11],
        b[12],
        b[13],
        b[14],
        b[15],
        i & 0xf
    )
}

/// Whether the interfaces of `a` and `b`, two instances, have the same names on a node
/// ([`port_name`]): their uids end alike.
pub fn same_ports(a: Uuid, b: Uuid) -> bool {
    a != b && a.as_bytes()[11..] == b.as_bytes()[11..]
}

/// What a port of ours is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Role {
    /// An instance's interface: its project network (for its lease), MAC and address.
    Instance {
        network: Uuid,
        mac: [u8; 6],
        ip: Ipv4Addr,
        /// Its client number for the metadata service, if it has one.
        client: Option<u16>,
    },
    /// A router's or the egress's leg: switched normally.
    Infra,
}

/// A port of ours on the bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    pub name: String,
    /// Its segment: a private network, or a provider network.
    pub segment: Uuid,
    pub tag: u16,
    pub role: Role,
}

pub(crate) fn mac_str(m: [u8; 6]) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// All of the bridge's flows, for `ovs-ofctl replace-flows`.
/// With `meta`, the metadata port is on the bridge and instance ports with a client number reach
/// it.
pub fn flows(ports: &[Port], uplinks: &[String], local_macs: &[[u8; 6]], meta: bool) -> String {
    let mut f = Vec::new();
    for p in ports {
        let Role::Instance {
            mac, ip, client, ..
        } = &p.role
        else {
            f.push(format!("priority=50,in_port={},actions=NORMAL", p.name));
            continue;
        };
        let (n, mac, ip, tag) = (&p.name, mac_str(*mac), *ip, p.tag);
        // Untagged frames only: a tag from the guest never counts.
        let own = format!("in_port={n},vlan_tci=0x0000/0x1fff,dl_src={mac}");
        // Its DHCP requests: to the DHCP port, tagged, wherever they were sent.
        f.push(format!(
            "priority=300,{own},udp,tp_src=68,tp_dst=67,actions=mod_vlan_vid:{tag},output:{DHCP_PORT}"
        ));
        // A DHCP server in the guest, or replies to other guests' clients: never.
        f.push(format!(
            "priority=290,in_port={n},udp,tp_src=67,actions=drop"
        ));
        f.push(format!(
            "priority=290,in_port={n},udp,tp_dst=68,actions=drop"
        ));
        // The metadata service's address is the node's: a request that does not go to the service, by
        // the flows below, goes nowhere. Whoever answered it would give the guest what it runs as root.
        f.push(format!(
            "priority=250,in_port={n},ip,nw_dst={},actions=drop",
            metadata::ADDRESS
        ));
        // Its own address and ARP for it.
        f.push(format!(
            "priority=200,{own},arp,arp_spa={ip},arp_sha={mac},actions=NORMAL"
        ));
        f.push(format!("priority=200,{own},ip,nw_src={ip},actions=NORMAL"));
        f.push(format!("priority=100,in_port={n},actions=drop"));
        // DHCP replies for it, from the DHCP port, on its tag.
        f.push(format!(
            "priority=300,in_port={DHCP_PORT},dl_vlan={tag},dl_dst={mac},udp,tp_src=67,tp_dst=68,actions=strip_vlan,output:{n}"
        ));
        if let (true, Some(c)) = (meta, client) {
            f.extend(metadata::flows(n, &mac, ip, *c));
        }
    }
    if meta {
        f.push(format!(
            "priority=100,in_port={},actions=drop",
            metadata::META_PORT
        ));
    }
    for u in uplinks {
        // Our guests' and the egress's MACs never come from outside: the switch would learn them
        // there and lose them here.
        for m in local_macs {
            f.push(format!(
                "priority=60,in_port={u},dl_src={},actions=drop",
                mac_str(*m)
            ));
        }
        f.push(format!("priority=50,in_port={u},actions=NORMAL"));
    }
    f.push(format!("priority=100,in_port={DHCP_PORT},actions=drop"));
    // Anything else, such as a port added before its flows: dropped.
    f.push("priority=0,actions=drop".into());
    let mut out = f.join("\n");
    out.push('\n');
    out
}

/// Tags for `networks`: the ones they have, the lowest free for the others, never one of
/// `reserved` (tags on ports that are not ours).
pub fn tags(
    networks: &BTreeSet<Uuid>,
    had: &BTreeMap<Uuid, u16>,
    reserved: &BTreeSet<u16>,
) -> BTreeMap<Uuid, u16> {
    let mut out: BTreeMap<Uuid, u16> = had
        .iter()
        .filter(|(n, t)| networks.contains(n) && !reserved.contains(t))
        .map(|(n, t)| (*n, *t))
        .collect();
    let mut used: BTreeSet<u16> = out.values().chain(reserved).copied().collect();
    let mut next = 1u16;
    for n in networks {
        if out.contains_key(n) {
            continue;
        }
        while used.contains(&next) {
            next += 1;
        }
        if next > 4094 {
            tracing::error!(network = %n, "no VLAN tag left on the node's bridge");
            continue;
        }
        out.insert(*n, next);
        used.insert(next);
    }
    out
}

/// A port of the bridge as OVS has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvsPort {
    pub name: String,
    pub tag: Option<u16>,
    /// The segment it was put on by us; `None` for ports that are not ours.
    pub network: Option<Uuid>,
    /// Ours as the uplink of this physnet.
    pub uplink: Option<String>,
    /// An instance port's client number for the metadata service.
    pub meta: Option<u16>,
}

/// Parses `ovs-vsctl --format=json --columns=name,tag,external_ids list Port`.
pub fn parse_ports(json: &str) -> Result<Vec<OvsPort>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let rows = v["data"].as_array().ok_or("no data")?;
    let mut out = Vec::new();
    for r in rows {
        let name = r[0].as_str().ok_or("no name")?.to_owned();
        // An empty optional column is ["set", []].
        let tag = r[1].as_u64().and_then(|t| u16::try_from(t).ok());
        let (mut network, mut uplink, mut meta) = (None, None, None);
        if let Some(pairs) = r[2][1].as_array() {
            for kv in pairs {
                match kv[0].as_str() {
                    Some(NETWORK_KEY) => network = kv[1].as_str().and_then(|s| s.parse().ok()),
                    Some(UPLINK_KEY) => uplink = kv[1].as_str().map(str::to_owned),
                    Some(META_KEY) => meta = kv[1].as_str().and_then(|s| s.parse().ok()),
                    _ => {}
                }
            }
        }
        out.push(OvsPort {
            name,
            tag,
            network,
            uplink,
            meta,
        });
    }
    Ok(out)
}

/// What the datapath runs. Faked in tests.
pub trait Host: Send + Sync {
    /// Runs `prog` with `args` (and `stdin`), returning its output.
    fn run(
        &self,
        prog: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> impl Future<Output = Result<String, String>> + Send;
    /// Runs `prog` as [`Host::run`] does, in the network namespace `ns` of `ip netns`: started
    /// from a thread of the agent that entered it, never through `ip netns exec` (Q72 a).
    fn run_in(
        &self,
        ns: &str,
        prog: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> impl Future<Output = Result<String, String>> + Send;
    /// Writes `settings` (a file under `/proc/sys/net`, as `ipv4/ip_forward`, and its value) in
    /// the network namespace `ns` of `ip netns`, in order, from a thread of the agent that entered
    /// it; stops at the first that fails. The wait for it is bounded by the same timeout as a
    /// command (a write to procfs does not block, but the thread's start, open and `setns` are
    /// waited for too); the timeout ends the wait, not the thread, which finishes its writes.
    fn sysctl_in(
        &self,
        ns: &str,
        settings: &[(&str, &str)],
    ) -> impl Future<Output = Result<(), String>> + Send;
    /// Whether the network interface `name` exists.
    fn has_link(&self, name: &str) -> bool;
    /// Writes the DHCP leases for the DHCP process (atomically).
    fn write_leases(&self, leases: &[u8]) -> std::io::Result<()>;
    /// Where the DHCP process reads them.
    fn leases_path(&self) -> &std::path::Path;
    /// Writes the metadata service's index (atomically), for its user only.
    fn write_metadata(&self, index: &[u8]) -> std::io::Result<()>;
    /// Writes an instance's file beside it, in the same way ([`metadata::Guest::file`]).
    fn write_guest(&self, name: &str, contents: &[u8]) -> std::io::Result<()>;
    /// Where the metadata process reads the index.
    fn metadata_path(&self) -> &std::path::Path;
}

/// The real host.
#[derive(Debug, Clone)]
pub struct System {
    /// Where the DHCP process reads its leases.
    pub leases: PathBuf,
    /// Where the metadata process reads its index, and the instances' files beside it.
    pub metadata: PathBuf,
}

impl Default for System {
    fn default() -> Self {
        Self {
            // Its own directory right under /run: the DHCP user must get to it.
            leases: PathBuf::from("/run/torngat-dhcp/leases.json"),
            metadata: PathBuf::from("/run/torngat-meta/table.json"),
        }
    }
}

/// The group id of `name`, from /etc/group.
fn group_id(name: &str) -> std::io::Result<u32> {
    std::fs::read_to_string("/etc/group")?
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            (f.next()? == name).then_some(())?;
            f.nth(1)?.parse().ok()
        })
        .ok_or_else(|| std::io::Error::other(format!("no group {name}")))
}

/// The temporary file [`write_atomic`] writes `path` through, left behind by a crash before its
/// rename.
fn tmp_of(path: &std::path::Path) -> PathBuf {
    path.with_extension("tmp")
}

/// `dir` is as the agent's unit makes the metadata table's: a directory of `owner` (the agent's user), of
/// group `gid`, set-group-id, with `mode` (its other bits).
fn group_dir(dir: &std::path::Path, owner: u32, gid: u32, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = std::fs::symlink_metadata(dir)?;
    let ok = m.file_type().is_dir()
        && m.uid() == owner
        && m.gid() == gid
        && m.permissions().mode() & 0o7777 == mode | 0o2000;
    ok.then_some(()).ok_or_else(|| {
        std::io::Error::other(format!(
            "{}: not a set-group-id directory of this user, of group {gid} and mode {:o} (torngatd.service makes it)",
            dir.display(),
            mode | 0o2000
        ))
    })
}

/// Writes `bytes` to `path` atomically, as a file with `file_mode`, in its own directory. The file
/// is made private before anything is in it.
///
/// Without `gid`, the agent makes the directory (one level) and gives it `dir_mode`. With `gid`,
/// the directory is its unit's (`torngatd.service`, `ExecStartPre=+install -d -m 2750 -g
/// torngat-meta`): checked, never made or changed here, to be the agent's user's, of group `gid`,
/// set-group-id and of `dir_mode`. The file gets its group from it: the agent has no `CAP_CHOWN`
/// to give it one (#144 step 1).
fn write_atomic(
    path: &std::path::Path,
    bytes: &[u8],
    dir_mode: u32,
    file_mode: u32,
    gid: Option<u32>,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path.parent().unwrap_or(std::path::Path::new("/"));
    match gid {
        Some(gid) => group_dir(dir, rustix::process::geteuid().as_raw(), gid, dir_mode)?,
        None => {
            // One level: everything above it must already let the reader through.
            if let Err(e) = std::fs::create_dir(dir)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(e);
            }
            // Whatever the agent's umask.
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(dir_mode))?;
        }
    }
    let tmp = tmp_of(path);
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.set_permissions(std::fs::Permissions::from_mode(file_mode))?;
        f.write_all(bytes)?;
    }
    std::fs::rename(tmp, path)
}

/// A command of the datapath: `stdin` piped when there is one, its output kept, killed on drop.
fn command(prog: &str, args: &[&str], stdin: bool) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args)
        .stdin(if stdin {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    cmd
}

/// The output of a command `start` starts: feeds it `stdin`, waits at most [`COMMAND_TIMEOUT`]
/// for its start and its end together.
async fn output(
    prog: &str,
    args: &[&str],
    stdin: Option<&[u8]>,
    start: impl Future<Output = Result<tokio::process::Child, String>>,
) -> Result<String, String> {
    use tokio::io::AsyncWriteExt;
    // A stuck command (a hung ovsdb) must not hold up the agent's session: killed on drop. A
    // start that hangs is given up too; a child it makes later is dropped, so killed.
    let done = async {
        let mut child = start.await.map_err(|e| format!("{prog}: {e}"))?;
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(input)
                .await
                .map_err(|e| format!("{prog}: {e}"))?;
        }
        child
            .wait_with_output()
            .await
            .map_err(|e| format!("{prog}: {e}"))
    };
    let out = tokio::time::timeout(COMMAND_TIMEOUT, done)
        .await
        .map_err(|_| format!("{prog}: no answer in {COMMAND_TIMEOUT:?}"))??;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{prog} {}: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

impl Host for System {
    async fn run(&self, prog: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<String, String> {
        let start = async {
            command(prog, args, stdin.is_some())
                .spawn()
                .map_err(|e| e.to_string())
        };
        output(prog, args, stdin, start).await
    }

    async fn run_in(
        &self,
        ns: &str,
        prog: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> Result<String, String> {
        let start = crate::netns::spawn(ns, command(prog, args, stdin.is_some()));
        output(prog, args, stdin, start)
            .await
            .map_err(|e| format!("in {ns}: {e}"))
    }

    async fn sysctl_in(&self, ns: &str, settings: &[(&str, &str)]) -> Result<(), String> {
        tokio::time::timeout(COMMAND_TIMEOUT, crate::netns::sysctl(ns, settings))
            .await
            .unwrap_or_else(|_| Err(format!("no answer in {COMMAND_TIMEOUT:?}")))
            .map_err(|e| format!("in {ns}: {e}"))
    }

    fn has_link(&self, name: &str) -> bool {
        std::path::Path::new("/sys/class/net").join(name).exists()
    }

    fn write_leases(&self, leases: &[u8]) -> std::io::Result<()> {
        // Read by the DHCP process's user: addresses and MACs, nothing secret to the node.
        write_atomic(&self.leases, leases, 0o755, 0o644, None)
    }

    fn leases_path(&self) -> &std::path::Path {
        &self.leases
    }

    fn write_metadata(&self, index: &[u8]) -> std::io::Result<()> {
        // User data may be sensitive: root and the metadata process's group only.
        let gid = group_id(metadata::META_USER)?;
        write_atomic(&self.metadata, index, 0o750, 0o640, Some(gid))
    }

    fn write_guest(&self, name: &str, contents: &[u8]) -> std::io::Result<()> {
        let gid = group_id(metadata::META_USER)?;
        let path = self.metadata.with_file_name(name);
        write_atomic(&path, contents, 0o750, 0o640, Some(gid))
    }

    fn metadata_path(&self) -> &std::path::Path {
        &self.metadata
    }
}

/// The networks side of the agent: what it does with the node's networks each pass.
pub trait Network: Send {
    /// Whether all of it was done: then nothing is left of the ports of instances that do not run,
    /// of those that ended before this agent started too. Also when there was nothing to look at: no
    /// instance has a network, and the node has no switch of ours.
    fn apply(
        &mut self,
        instances: &[Instance],
        nets: &NodeNetworks,
    ) -> impl Future<Output = bool> + Send;

    /// Removes what the guests of instances that are not among `instances`, or have a newer generation
    /// there, got from the metadata service: it can hold a key that was removed since. Until the
    /// new is fetched a guest is told to ask again.
    fn forget_guests(&mut self, instances: &[Instance]) {
        let _ = instances;
    }

    /// Fetches from the controller what the guests of `instances` get from the metadata service, where
    /// it is not there yet, for the next [`Network::apply`].
    fn fetch_guests(
        &mut self,
        client: &mut ControlClient<Channel>,
        instances: &[Instance],
    ) -> impl Future<Output = ()> + Send {
        let _ = (client, instances);
        async {}
    }

    /// Empties what the datapath keeps of instances for the processes that serve them (the DHCP
    /// leases, the metadata index and the instances' files with their user data), whatever was written
    /// before and by whom:
    /// the node stops running its instance side. An error when it could not.
    fn clear(&mut self) -> impl Future<Output = Result<(), String>> + Send {
        async { Ok(()) }
    }
}

/// No datapath: for tests, and nodes without networks.
#[derive(Debug, Default)]
pub struct Off;

impl Network for Off {
    async fn apply(&mut self, _: &[Instance], _: &NodeNetworks) -> bool {
        true
    }
}

/// The datapath of a node by its roles ([`crate::roles`]): `None` on a node without `compute`,
/// which constructs none and touches nothing.
impl<N: Network> Network for Option<N> {
    async fn apply(&mut self, instances: &[Instance], nets: &NodeNetworks) -> bool {
        match self {
            Some(n) => n.apply(instances, nets).await,
            None => true,
        }
    }

    fn forget_guests(&mut self, instances: &[Instance]) {
        if let Some(n) = self {
            n.forget_guests(instances);
        }
    }

    async fn fetch_guests(&mut self, client: &mut ControlClient<Channel>, instances: &[Instance]) {
        if let Some(n) = self {
            n.fetch_guests(client, instances).await;
        }
    }

    async fn clear(&mut self) -> Result<(), String> {
        match self {
            Some(n) => n.clear().await,
            None => Ok(()),
        }
    }
}

/// The Open vSwitch datapath.
#[derive(Debug)]
pub struct Ovs<H> {
    host: H,
    /// This program, run as the DHCP process; `None`: the caller runs [`dhcp::serve`] itself.
    exe: Option<PathBuf>,
    /// The bridge and DHCP port were set up (again after any error).
    based: bool,
    /// The last pass failed.
    failed: bool,
    /// The last leases written: only changes are. Flows are replaced every pass (a diff for
    /// OVS): a restarted switch gets them back.
    leases: Option<Vec<u8>>,
    /// The DHCP process was started by this agent: one left from before (an older binary, other
    /// arguments) is replaced once.
    dhcp_started: bool,
    /// The metadata index on disk (`None`: not known), and whether this agent started the metadata
    /// process.
    meta: Option<BTreeMap<Ipv4Addr, Guest>>,
    meta_started: bool,
    /// The instances whose metadata file is written.
    guests: Guests,
    /// The client numbers of the last pass, by port, however far it got.
    clients: BTreeMap<String, u16>,
    /// Client numbers that no port has any more, and since when ([`metadata::REST`]).
    freed: BTreeMap<u16, tokio::time::Instant>,
    /// The metadata namespace and port are set up (again after an error).
    meta_ready: bool,
}

impl<H: Host> Ovs<H> {
    pub fn new(host: H, exe: Option<PathBuf>) -> Self {
        Self {
            host,
            exe,
            based: false,
            failed: false,
            leases: None,
            dhcp_started: false,
            meta: None,
            meta_started: false,
            guests: Guests::default(),
            clients: BTreeMap::new(),
            freed: BTreeMap::new(),
            meta_ready: false,
        }
    }

    async fn vsctl(&self, args: &[&str]) -> Result<String, String> {
        self.host.run(VSCTL, args, None).await
    }

    /// The bridge and the DHCP port, as they should be: once, and again after an error.
    async fn base(&mut self) -> Result<(), String> {
        if self.based {
            return Ok(());
        }
        self.vsctl(&[
            "--may-exist",
            "add-br",
            BRIDGE,
            "--",
            "set",
            "Bridge",
            BRIDGE,
            "fail-mode=secure",
        ])
        .await?;
        if !self.host.has_link(DHCP_PORT) {
            self.host
                .run(
                    IP,
                    &[
                        "tuntap", "add", "dev", DHCP_PORT, "mode", "tap", "user", DHCP_USER,
                    ],
                    None,
                )
                .await?;
        }
        // The host's own IPv6 says nothing on it (router solicitations, MLD). A host without IPv6
        // has no such key: nothing to turn off.
        let _ = self
            .host
            .run(
                SYSCTL,
                &[
                    "-q",
                    "-w",
                    &format!("net.ipv6.conf.{DHCP_PORT}.disable_ipv6=1"),
                ],
                None,
            )
            .await;
        self.host
            .run(IP, &["link", "set", DHCP_PORT, "up"], None)
            .await?;
        self.vsctl(&[
            "--may-exist",
            "add-port",
            BRIDGE,
            DHCP_PORT,
            "--",
            "set",
            "Port",
            DHCP_PORT,
            "vlan_mode=trunk",
        ])
        .await?;
        self.based = true;
        Ok(())
    }

    async fn state(&self, unit: &str) -> Result<String, String> {
        let show = ["show", "-p", "ActiveState", "--value", unit];
        let state = self.host.run(crate::qemu::SYSTEMCTL, &show, None).await?;
        Ok(state.trim().to_owned())
    }

    /// Stops `unit` if it runs, and waits until it has ended.
    async fn stop(&self, unit: &str) -> Result<(), String> {
        if !matches!(self.state(unit).await?.as_str(), "inactive" | "failed") {
            self.host
                .run(crate::qemu::SYSTEMCTL, &["stop", unit], None)
                .await?;
        }
        Ok(())
    }

    /// Starts this program as `unit`, run by `user` with `confinement` and `args`, if it is not
    /// running. One left from before this agent (`started` false: an older binary, other
    /// arguments) is replaced once. Returns whether it was started, or was by this agent.
    async fn process(
        &self,
        unit: &str,
        started: bool,
        user: &str,
        confinement: Vec<String>,
        args: &[&str],
    ) -> Result<bool, String> {
        let Some(exe) = &self.exe else {
            return Ok(false);
        };
        if started {
            // Restarting after a crash counts as running: starting another would clash.
            let state = self.state(unit).await.unwrap_or_default();
            if matches!(state.as_str(), "active" | "activating" | "reloading") {
                return Ok(true);
            }
        }
        self.stop(unit).await?;
        // A failed unit of the same name would block the new one.
        let _ = self
            .host
            .run(crate::qemu::SYSTEMCTL, &["reset-failed", unit], None)
            .await;
        // After an upgrade the running binary's path ends in " (deleted)": the new one is there.
        let exe = exe.to_string_lossy();
        let exe = exe.strip_suffix(" (deleted)").unwrap_or(&exe).to_owned();
        let mut run: Vec<String> = vec![
            format!("--unit={unit}"),
            "--collect".into(),
            "--quiet".into(),
            format!("--property=User={user}"),
            "--property=Restart=always".into(),
            "--property=RestartSec=1".into(),
        ];
        for p in confinement {
            run.push(format!("--property={p}"));
        }
        run.push("--".into());
        run.push(exe);
        run.extend(args.iter().map(|a| (*a).to_owned()));
        let run: Vec<&str> = run.iter().map(String::as_str).collect();
        self.host.run(crate::qemu::SYSTEMD_RUN, &run, None).await?;
        Ok(true)
    }

    /// The DHCP process, started if it is not running.
    async fn dhcp_process(&mut self) -> Result<(), String> {
        let leases = self.host.leases_path().to_string_lossy().into_owned();
        self.dhcp_started = self
            .process(
                DHCP_UNIT,
                self.dhcp_started,
                DHCP_USER,
                dhcp_confinement(),
                &["dhcp-server", "--tap", DHCP_PORT, "--leases", &leases],
            )
            .await?;
        Ok(())
    }

    /// The metadata process, started if it is not running.
    async fn meta_process(&mut self) -> Result<(), String> {
        let table = self.host.metadata_path().to_string_lossy().into_owned();
        let listen = format!("{}:80", metadata::ADDRESS);
        self.meta_started = self
            .process(
                metadata::META_UNIT,
                self.meta_started,
                metadata::META_USER,
                metadata::confinement(),
                &["metadata-server", "--listen", &listen, "--table", &table],
            )
            .await?;
        Ok(())
    }

    /// One pass. Errors are the caller's to log; the next pass tries again.
    pub async fn reconcile(
        &mut self,
        instances: &[Instance],
        nets: &NodeNetworks,
    ) -> Result<(), String> {
        let any = instances.iter().any(|i| !i.status.interfaces.is_empty());
        // A node that never had an instance network sets nothing up. One whose last pass failed, or
        // whose bridge is there from before this agent started, may have ports left.
        if !any && !self.based && !self.failed && !self.host.has_link(BRIDGE) {
            return Ok(());
        }
        self.base().await?;
        let table = dhcp::table(instances, nets);
        let had = parse_ports(
            &self
                .vsctl(&[
                    "--format=json",
                    "--columns=name,tag,external_ids",
                    "list",
                    "Port",
                ])
                .await?,
        )?;
        let ours = |p: &&OvsPort| p.network.is_some() || p.uplink.is_some();
        let had_tags: BTreeMap<Uuid, u16> = had
            .iter()
            .filter_map(|p| Some((p.network?, p.tag?)))
            .collect();
        let live = |p: &&ProviderNetwork| p.metadata.delete_time.is_none();

        // Segments: a project network's own (private), or its provider network's.
        let mut segment_of: BTreeMap<Uuid, (Uuid, Option<&ProviderNetwork>)> = BTreeMap::new();
        for n in nets
            .networks
            .iter()
            .filter(|n| n.metadata.delete_time.is_none())
        {
            let seg = match &n.spec {
                NetworkSpec::Private { .. } => (n.metadata.uid, None),
                NetworkSpec::Provider { network } => {
                    let Some(p) = nets
                        .provider_networks
                        .iter()
                        .filter(live)
                        .find(|p| &p.metadata.name == network)
                    else {
                        continue;
                    };
                    (p.metadata.uid, Some(p))
                }
            };
            segment_of.insert(n.metadata.uid, seg);
        }
        let cidr_of: BTreeMap<Uuid, Cidr> = nets
            .networks
            .iter()
            .filter_map(|n| match &n.spec {
                NetworkSpec::Private { cidr } => Some((n.metadata.uid, *cidr)),
                NetworkSpec::Provider { .. } => None,
            })
            .collect();

        // Interfaces whose host interface exists, with an address on a network the node has.
        let mut wanted_instances = Vec::new();
        for inst in instances
            .iter()
            .filter(|i| i.metadata.delete_time.is_none())
        {
            for (i, f) in inst.status.interfaces.iter().enumerate() {
                let (Some(ip), Some(mac)) = (f.ip, parse_mac(&f.mac)) else {
                    continue;
                };
                if !table
                    .get(&f.network_uid)
                    .is_some_and(|l| l.contains_key(&mac))
                {
                    continue;
                }
                let Some((seg, provider)) = segment_of.get(&f.network_uid) else {
                    continue;
                };
                let name = port_name(inst.metadata.uid, i);
                if self.host.has_link(&name) {
                    wanted_instances.push((name, *seg, *provider, f.network_uid, mac, ip, inst));
                }
            }
        }

        // Routers for the private networks with instances here; the egress if there is one.
        let private: BTreeSet<Uuid> = wanted_instances
            .iter()
            .filter(|w| w.2.is_none())
            .map(|w| w.1)
            .collect();
        let egress_net = nets.egress.as_ref().and_then(|e| {
            let p = nets
                .provider_networks
                .iter()
                .filter(live)
                .find(|p| p.metadata.name == e.network)?;
            Some((e, p))
        });
        let egress_net = egress_net.filter(|_| !private.is_empty());

        // Uplinks of the physnets in use; one that the host has an address on is refused.
        let mut physnets: BTreeMap<String, Vec<&ProviderNetwork>> = BTreeMap::new();
        for p in wanted_instances
            .iter()
            .filter_map(|w| w.2)
            .chain(egress_net.map(|e| e.1))
        {
            let v = physnets.entry(p.spec.physnet.to_string()).or_default();
            if !v.iter().any(|q| q.metadata.uid == p.metadata.uid) {
                v.push(p);
            }
        }
        let mut uplinks: BTreeMap<String, (String, Vec<&ProviderNetwork>)> = BTreeMap::new();
        for (physnet, provs) in physnets {
            let Some(h) = host_network_for(nets, &physnet) else {
                tracing::warn!(%physnet, "no host network of this node reaches the physnet");
                continue;
            };
            let uplink = h.spec.uplink.clone();
            if !self.host.has_link(&uplink) {
                tracing::warn!(%uplink, "the uplink is not there");
                continue;
            }
            // An address of the host on it, or on a link over it (a VLAN, a bond member's
            // master): it may carry the node's own traffic.
            let addrs = self.host.run(IP, &["-j", "addr", "show"], None).await?;
            if host_uses(&addrs, &uplink) {
                tracing::error!(%uplink, "the host uses the uplink: not taken");
                continue;
            }
            // One VLAN, one segment, one untagged network per uplink: a provider network that
            // would share another's is left out.
            let mut seen: BTreeSet<Option<u16>> = BTreeSet::new();
            let mut provs = provs;
            provs.sort_by(|a, b| a.metadata.name.cmp(&b.metadata.name));
            provs.retain(|p| {
                let vlan = p.spec.vlan;
                let clash = !seen.insert(vlan)
                    || vlan.is_some_and(|v| {
                        uplinks
                            .values()
                            .any(|(_, o)| o.iter().any(|q| q.spec.vlan == Some(v)))
                    });
                if clash {
                    tracing::error!(network = %p.metadata.name, ?vlan,
                        "another provider network on this node has its VLAN: left out");
                }
                !clash
            });
            uplinks.insert(physnet, (uplink, provs));
        }
        let usable = |p: &ProviderNetwork| {
            uplinks
                .get(p.spec.physnet.as_str())
                .is_some_and(|(_, v)| v.iter().any(|q| q.metadata.uid == p.metadata.uid))
        };
        wanted_instances.retain(|w| w.2.is_none_or(usable));
        let egress_net = egress_net.filter(|e| usable(e.1));

        // Tags: a provider network's VLAN; the others' chosen, never one in use otherwise.
        let mut fixed: BTreeMap<Uuid, u16> = BTreeMap::new();
        let mut segments: BTreeSet<Uuid> = BTreeSet::new();
        for (_, provs) in uplinks.values() {
            for p in provs {
                match p.spec.vlan {
                    Some(v) => {
                        fixed.insert(p.metadata.uid, v);
                    }
                    None => {
                        segments.insert(p.metadata.uid);
                    }
                }
            }
        }
        segments.extend(&private);
        let reserved: BTreeSet<u16> = had
            .iter()
            .filter(|p| !ours(p))
            .filter_map(|p| p.tag)
            .chain(fixed.values().copied())
            .collect();
        let mut seg_tags = tags(&segments, &had_tags, &reserved);
        seg_tags.extend(fixed);

        // Routers and the egress first: their legs must exist to be ports.
        let routers: Vec<Router> = private
            .iter()
            .filter_map(|n| {
                Some(Router {
                    network: *n,
                    cidr: *cidr_of.get(n)?,
                    tag: *seg_tags.get(n)?,
                })
            })
            .collect();
        let egress = egress_net.map(|(e, p)| Egress {
            ip: e.ip,
            cidr: p.spec.pool.cidr,
            gateway: p.spec.pool.gateway,
            // What DHCP tells private networks: any egress network's name servers.
            dns: nets
                .provider_networks
                .iter()
                .filter(live)
                .filter(|q| q.spec.egress)
                .flat_map(|q| q.spec.dns.iter().copied())
                .collect(),
            mtu: host_network_for(nets, p.spec.physnet.as_str()).map_or(1500, |h| h.spec.mtu),
        });
        // A router that cannot be set up leaves its network without a way out, not the others:
        // their ports and flows are set anyway.
        if let Err(e) = router::reconcile(&self.host, &routers, egress.as_ref()).await {
            tracing::warn!(error = %e, "routers not set up");
        }

        // The metadata service: its namespace, then its port; again if the port is gone. Without
        // it guests get no metadata, and the rest is set anyway.
        if !had.iter().any(|p| p.name == metadata::META_PORT)
            || !self.host.has_link(metadata::META_PORT)
        {
            self.meta_ready = false;
        }
        if !self.meta_ready {
            let set = match metadata::reconcile_ns(&self.host).await {
                Ok(()) => self
                    .vsctl(&["--may-exist", "add-port", BRIDGE, metadata::META_PORT])
                    .await
                    .map(drop),
                Err(e) => Err(e),
            };
            match set {
                Ok(()) => self.meta_ready = true,
                Err(e) => tracing::warn!(error = %e, "metadata service not set up"),
            }
        }
        let meta = self.meta_ready;
        // As the switch has them, and as this agent gave them last: a port may be gone from the switch
        // outside a pass.
        let mut had_clients: BTreeMap<String, u16> = had
            .iter()
            .filter_map(|p| Some((p.name.clone(), p.meta?)))
            .collect();
        had_clients.append(&mut self.clients);
        // Only ports whose guest's file is there get a number, and with it their flows: a guest that
        // is told "not found" before that goes on without its keys and user data.
        let names: Vec<String> = wanted_instances
            .iter()
            .filter(|w| self.guests.ready(w.6).is_some())
            .map(|w| w.0.clone())
            .collect();
        let now = tokio::time::Instant::now();
        self.freed.retain(|_, since| now - *since < metadata::REST);
        let resting = self.freed.keys().copied().collect();
        let client_of = metadata::clients(&had_clients, &names, &resting);
        let mut meta_index = BTreeMap::new();
        let mut ports: Vec<Port> = Vec::new();
        for (name, seg, _, network, mac, ip, inst) in wanted_instances {
            let Some(tag) = seg_tags.get(&seg) else {
                continue;
            };
            let client = client_of.get(&name).copied();
            if let (Some(c), Some(g)) = (client, self.guests.ready(inst)) {
                meta_index.insert(metadata::client(c), g);
                self.clients.insert(name.clone(), c);
            }
            ports.push(Port {
                tag: *tag,
                name,
                segment: seg,
                role: Role::Instance {
                    network,
                    mac,
                    ip,
                    client,
                },
            });
        }
        // The number of each port that is not kept rests from now.
        let gone = had_clients
            .into_iter()
            .filter(|(p, c)| self.clients.get(p) != Some(c));
        self.freed.extend(gone.map(|(_, c)| (c, now)));
        for r in &routers {
            ports.push(Port {
                name: router::router_port(r.network),
                segment: r.network,
                tag: r.tag,
                role: Role::Infra,
            });
        }
        // Legs that exist: a router that failed has none yet.
        ports.retain(|p| p.role != Role::Infra || self.host.has_link(&p.name));
        if let Some((_, p)) = egress_net
            && let Some(t) = seg_tags.get(&p.metadata.uid)
            && self.host.has_link(router::EGRESS_PORT)
        {
            ports.push(Port {
                name: router::EGRESS_PORT.into(),
                segment: p.metadata.uid,
                tag: *t,
                role: Role::Infra,
            });
        }
        let uplink_names: Vec<String> = uplinks.values().map(|(u, _)| u.clone()).collect();
        let mut local_macs: Vec<[u8; 6]> = ports
            .iter()
            .filter_map(|p| match p.role {
                Role::Instance { mac, .. } => Some(mac),
                Role::Infra => None,
            })
            .collect();
        if let Some(e) = &egress {
            local_macs.push(router::egress_mac(e.ip));
        }

        // First the flows of the ports that stay as they are, so that nothing of a port that goes
        // or changes is left for a port that gets its number. Then ports go and come (dropped by
        // default until their flows), then all flows.
        let client = |p: &Port| match p.role {
            Role::Instance { client, .. } => client,
            Role::Infra => None,
        };
        let same = |p: &Port| {
            had.iter().any(|h| {
                h.name == p.name
                    && h.tag == Some(p.tag)
                    && h.network == Some(p.segment)
                    && h.meta == client(p)
            })
        };
        // Their metadata flows only where the index on disk already gives their number what this pass
        // will: a port added, or an instance changed, in a pass that ended before its index was written
        // is "unchanged" now, and that index still names what was there before.
        let served = |c: &u16| {
            let c = metadata::client(*c);
            self.meta.as_ref().and_then(|m| m.get(&c)) == meta_index.get(&c)
        };
        let mut unchanged: Vec<Port> = ports.iter().filter(|p| same(p)).cloned().collect();
        for p in &mut unchanged {
            if let Role::Instance { client, .. } = &mut p.role {
                *client = client.filter(served);
            }
        }
        let kept_uplinks: Vec<String> = uplink_names
            .iter()
            .filter(|u| had.iter().any(|h| &h.name == *u && h.uplink.is_some()))
            .cloned()
            .collect();
        self.replace_flows(&unchanged, &kept_uplinks, &local_macs, meta)
            .await?;
        for p in had.iter().filter(ours) {
            let wanted = ports.iter().any(|w| w.name == p.name) || uplink_names.contains(&p.name);
            if !wanted {
                self.vsctl(&["--if-exists", "del-port", BRIDGE, &p.name])
                    .await?;
            }
        }
        for p in ports.iter().filter(|p| !same(p)) {
            let tag = format!("tag={}", p.tag);
            let ext = format!("external_ids:{NETWORK_KEY}={}", p.segment);
            let mut args = vec![
                "--may-exist".to_owned(),
                "add-port".into(),
                BRIDGE.into(),
                p.name.clone(),
                "--".into(),
                "set".into(),
                "Port".into(),
                p.name.clone(),
                tag,
                ext,
            ];
            match client(p) {
                Some(c) => args.push(format!("external_ids:{META_KEY}={c}")),
                None => args.extend([
                    "--".into(),
                    "remove".into(),
                    "Port".into(),
                    p.name.clone(),
                    "external_ids".into(),
                    META_KEY.into(),
                ]),
            }
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            self.vsctl(&args).await?;
        }
        for (physnet, (uplink, provs)) in &uplinks {
            let mut vlans: Vec<u16> = provs
                .iter()
                .filter_map(|p| seg_tags.get(&p.metadata.uid).copied())
                .collect();
            vlans.sort_unstable();
            let native = provs
                .iter()
                .find(|p| p.spec.vlan.is_none())
                .and_then(|p| seg_tags.get(&p.metadata.uid));
            let trunks = format!(
                "trunks=[{}]",
                vlans
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let (mode, tag) = match native {
                Some(t) => ("vlan_mode=native-untagged".to_owned(), format!("tag={t}")),
                None => ("vlan_mode=trunk".to_owned(), "tag=[]".to_owned()),
            };
            let ext = format!("external_ids:{UPLINK_KEY}={physnet}");
            self.vsctl(&[
                "--may-exist",
                "add-port",
                BRIDGE,
                uplink,
                "--",
                "set",
                "Port",
                uplink,
                &mode,
                &tag,
                &trunks,
                &ext,
            ])
            .await?;
            self.host
                .run(IP, &["link", "set", uplink, "up"], None)
                .await?;
        }

        // Leases first, then flows: an instance gets DHCP once it can be answered.
        let mut entries = Vec::new();
        for p in &ports {
            let Role::Instance { network, mac, .. } = &p.role else {
                continue;
            };
            if let Some(l) = table.get(network).and_then(|l| l.get(mac)) {
                entries.push(PortLease {
                    tag: p.tag,
                    mac: mac_str(*mac),
                    lease: l.clone(),
                });
            }
        }
        let leases = serde_json::to_vec(&entries).map_err(|e| e.to_string())?;
        if self.leases.as_ref() != Some(&leases) {
            self.host
                .write_leases(&leases)
                .map_err(|e| format!("DHCP leases: {e}"))?;
            self.leases = Some(leases);
        }
        // The index before the flows of new or renumbered ports: a client number freed by a removed
        // instance must not reach that instance's data. Unchanged ports kept their numbers.
        // Not written: no metadata flows at all (the old index must not answer new ports), and
        // the rest is set anyway.
        let written = if meta {
            self.write_index(meta_index).await
        } else {
            Ok(())
        };
        let meta = meta && written.is_ok();
        self.replace_flows(&ports, &uplink_names, &local_macs, meta)
            .await?;
        // Last: until here the index before may name them. One that stays is in no index, so nobody is
        // answered from it.
        if let Err(e) = self.sweep() {
            tracing::warn!(error = %e, "tried again at the next pass");
        }
        // Out of flooding: it gets only what the flows send it. Every pass: it is the switch's
        // state, not its database's, and a restarted switch forgets it. Each service whatever
        // happens to the other.
        let dhcp = match self.no_flood(DHCP_PORT).await {
            Ok(()) => self.dhcp_process().await,
            Err(e) => Err(e),
        };
        let meta = if meta {
            match self.no_flood(metadata::META_PORT).await {
                Ok(()) => self.meta_process().await,
                Err(e) => Err(e),
            }
        } else {
            Ok(())
        };
        let errors: Vec<String> = [written, dhcp, meta]
            .into_iter()
            .filter_map(Result::err)
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Ends a metadata service that this agent did not start: it may be of a version that does not know
    /// this index and goes on with the one it has, and it may still be sending to client numbers that
    /// this agent takes for free.
    async fn end_meta_of_before(&mut self) -> Result<(), String> {
        if self.meta_started {
            return Ok(());
        }
        self.meta = None;
        self.stop(metadata::META_UNIT)
            .await
            .map_err(|e| format!("the metadata service of before cannot be stopped: {e}"))
    }

    /// Writes the metadata index if it changed, once no service of before is left.
    async fn write_index(&mut self, ports: BTreeMap<Ipv4Addr, Guest>) -> Result<(), String> {
        if self.exe.is_some() {
            self.end_meta_of_before().await?;
        }
        if self.meta.as_ref() != Some(&ports) {
            // Failed: what is on disk is not known any more.
            self.meta = None;
            let index =
                serde_json::to_vec(&Index::new(ports.clone())).map_err(|e| e.to_string())?;
            self.host
                .write_metadata(&index)
                .map_err(|e| format!("metadata index: {e}"))?;
            self.meta = Some(ports);
        }
        Ok(())
    }

    /// Writes the file of the guest of `inst`: `config`, as fetched from the controller.
    pub fn write_guest(&mut self, inst: &Instance, config: &GuestConfig) {
        let host = &self.host;
        self.guests
            .write(inst, config, |name, c| host.write_guest(name, c));
    }

    /// Removes the instances' files that are not (or no longer) written by this agent, those an
    /// earlier one left and those of a write cut short too. Nothing else in the directory. An error
    /// names those that stay.
    fn sweep(&self) -> Result<(), String> {
        let Some(dir) = self.host.metadata_path().parent() else {
            return Ok(());
        };
        let error = |e: std::io::Error| format!("metadata files: {e}");
        let files = match std::fs::read_dir(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            files => files.map_err(error)?,
        };
        let written = self.guests.files();
        let mut stay = Vec::new();
        for f in files {
            let name = f.map_err(error)?.file_name();
            if let Some(n) = name.to_str()
                && Guest::is_file(n)
                && !written.contains(n)
            {
                stay.extend(remove(&dir.join(n)).err());
            }
        }
        if stay.is_empty() {
            Ok(())
        } else {
            Err(stay.join("; "))
        }
    }

    async fn no_flood(&self, port: &str) -> Result<(), String> {
        self.host
            .run(OFCTL, &["mod-port", BRIDGE, port, "no-flood"], None)
            .await
            .map(drop)
    }

    async fn replace_flows(
        &self,
        ports: &[Port],
        uplinks: &[String],
        local_macs: &[[u8; 6]],
        meta: bool,
    ) -> Result<(), String> {
        self.host
            .run(
                OFCTL,
                &["--bundle", "replace-flows", BRIDGE, "-"],
                Some(flows(ports, uplinks, local_macs, meta).as_bytes()),
            )
            .await
            .map(|_| ())
    }
}

/// Removes an instance's metadata file, if it is there.
fn remove(file: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("metadata file {}: {e}", file.display()))
        }
        _ => Ok(()),
    }
}

/// The host network of this node that reaches `physnet`.
fn host_network_for<'a>(
    nets: &'a NodeNetworks,
    physnet: &str,
) -> Option<&'a torngat_api::network::HostNetwork> {
    nets.host_networks.iter().find(|h| {
        h.metadata.delete_time.is_none()
            && h.spec.roles.contains(&TrafficRole::Provider)
            && h.spec.physnet.as_ref().map(|p| p.as_str()) == Some(physnet)
    })
}

/// Whether the host has a global address (`ip -j addr show`) on `uplink`, or on a link over it:
/// the bonds or bridges it is in (all the way up), and VLANs over any of those.
pub fn host_uses(addrs_json: &str, uplink: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(addrs_json) else {
        // Unknown: not taken.
        return true;
    };
    let links: Vec<&serde_json::Value> = v.as_array().into_iter().flatten().collect();
    let name = |l: &serde_json::Value| l["ifname"].as_str().map(str::to_owned);
    let mut related: BTreeSet<String> = [uplink.to_owned()].into();
    loop {
        let before = related.len();
        for l in &links {
            let Some(n) = name(l) else { continue };
            // Its master, if it is related; a link over a related one.
            if related.contains(&n)
                && let Some(m) = l["master"].as_str()
            {
                related.insert(m.to_owned());
            }
            if l["link"].as_str().is_some_and(|k| related.contains(k)) {
                related.insert(n);
            }
        }
        if related.len() == before {
            break;
        }
    }
    links.iter().any(|l| {
        name(l).is_some_and(|n| related.contains(&n))
            && l["addr_info"].as_array().is_some_and(|a| {
                a.iter()
                    .any(|x| x["local"].is_string() && x["scope"].as_str() == Some("global"))
            })
    })
}

/// The DHCP process's sandbox: the VM units' one, but in the host's network namespace (it
/// attaches to its tap by name) and with an IPv4 socket for the tap's ioctls; no addresses.
pub fn dhcp_confinement() -> Vec<String> {
    let mut p = crate::qemu::sandbox();
    p.extend([
        "IPAddressDeny=any".into(),
        // No unix sockets either: in the host's namespace they would reach abstract ones.
        "RestrictAddressFamilies=AF_INET".into(),
        "RestrictSUIDSGID=yes".into(),
        "LimitCORE=0".into(),
        "UMask=0077".into(),
        "CPUQuota=50%".into(),
        "DevicePolicy=closed".into(),
        "DeviceAllow=/dev/net/tun rw".into(),
        "MemoryMax=64M".into(),
        "TasksMax=16".into(),
        "SystemCallFilter=@system-service".into(),
        "SystemCallErrorNumber=EPERM".into(),
    ]);
    p
}

impl<H: Host> Network for Ovs<H> {
    fn forget_guests(&mut self, instances: &[Instance]) {
        for name in self.guests.forget(instances) {
            if let Err(e) = remove(&self.host.metadata_path().with_file_name(name)) {
                tracing::warn!(error = %e, "tried again once the networks are set up");
            }
        }
    }

    async fn fetch_guests(&mut self, client: &mut ControlClient<Channel>, instances: &[Instance]) {
        for inst in self.guests.lacking(instances) {
            if let Some(config) = metadata::fetch(client, inst).await {
                self.write_guest(inst, &config);
            }
        }
    }

    async fn apply(&mut self, instances: &[Instance], nets: &NodeNetworks) -> bool {
        let done = self.reconcile(instances, nets).await;
        self.failed = done.is_err();
        if let Err(e) = done {
            tracing::warn!(error = %e, "networks not set up");
            // Set again on the next pass. Not the metadata index: `meta` is what is on disk whatever
            // failed, and without it no port would have metadata flows for as long as this lasts.
            self.based = false;
            self.meta_ready = false;
            self.leases = None;
        }
        !self.failed
    }

    /// Writes empty leases and an empty index over those that exist, whatever this agent wrote
    /// (a datapath never set up in this run included: an earlier run may have left them). None
    /// is made where there is none, and a temporary file left by a write cut short is removed. The
    /// instances' files are removed, and written again if there is a next pass.
    async fn clear(&mut self) -> Result<(), String> {
        // Written again in full at the next pass, if there is one.
        (self.leases, self.meta) = (None, None);
        self.guests = Guests::default();
        let mut errors = Vec::new();
        for path in [self.host.leases_path(), self.host.metadata_path()] {
            match std::fs::remove_file(tmp_of(path)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    errors.push(format!("{}: {e}", tmp_of(path).display()));
                }
                _ => {}
            }
        }
        if self.host.leases_path().exists() {
            let empty = serde_json::to_vec(&Vec::<crate::dhcp::PortLease>::new())
                .map_err(|e| e.to_string())?;
            if let Err(e) = self.host.write_leases(&empty) {
                errors.push(format!("DHCP leases: {e}"));
            }
        }
        if self.host.metadata_path().exists() {
            // It would keep in memory what it read before.
            errors.extend(self.end_meta_of_before().await.err());
            let empty =
                serde_json::to_vec(&Index::new(BTreeMap::new())).map_err(|e| e.to_string())?;
            if let Err(e) = self.host.write_metadata(&empty) {
                errors.push(format!("metadata index: {e}"));
            }
        }
        errors.extend(self.sweep().err());
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    /// They see the host's /run, so a Unix socket would reach the ones there (the name resolver's).
    #[test]
    fn the_dhcp_and_metadata_units_make_no_unix_socket() {
        for p in [dhcp_confinement(), metadata::confinement()] {
            let families: Vec<&String> = p
                .iter()
                .filter(|x| x.starts_with("RestrictAddressFamilies="))
                .collect();
            assert_eq!(families, ["RestrictAddressFamilies=AF_INET"]);
        }
    }

    #[test]
    fn names() {
        let u: Uuid = "0190a1b2-c3d4-7e5f-8a6b-1c2d3e4f5a6b".parse().unwrap();
        assert_eq!(port_name(u, 3), "tgi2d3e4f5a6b3");
        assert!(port_name(u, 7).len() <= 15);
        let mut b = *u.as_bytes();
        b[10] ^= 1;
        let twin = Uuid::from_bytes(b);
        assert_eq!(port_name(twin, 3), port_name(u, 3));
        assert!(same_ports(twin, u) && !same_ports(u, u));
        b[15] ^= 1;
        assert!(!same_ports(Uuid::from_bytes(b), u));
    }

    #[test]
    fn tag_choice() {
        let (a, b, c) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let had: BTreeMap<Uuid, u16> = [(a, 2), (Uuid::now_v7(), 1)].into();
        let t = tags(&[a, b, c].into(), &had, &[3].into());
        assert_eq!(t[&a], 2);
        // 1 is free again: its network is gone.
        let mut rest = vec![t[&b], t[&c]];
        rest.sort();
        // 3 is a tag of a port that is not ours.
        assert_eq!(rest, [1, 4]);
    }

    #[test]
    fn flow_rules() {
        let p = Port {
            name: "tgi0102030405".into(),
            segment: Uuid::now_v7(),
            tag: 5,
            role: Role::Instance {
                network: Uuid::now_v7(),
                mac: [2, 1, 2, 3, 4, 5],
                ip: Ipv4Addr::new(10, 9, 0, 2),
                client: Some(3),
            },
        };
        let router = Port {
            name: "tgr0102030405".into(),
            segment: Uuid::now_v7(),
            tag: 5,
            role: Role::Infra,
        };
        let f = flows(&[p, router], &["eth1".into()], &[[2, 1, 2, 3, 4, 5]], true);
        for want in [
            "in_port=tgi0102030405,vlan_tci=0x0000/0x1fff,dl_src=02:01:02:03:04:05,udp,tp_src=68,tp_dst=67,actions=mod_vlan_vid:5,output:tg-dhcp",
            "in_port=tgi0102030405,udp,tp_src=67,actions=drop",
            "in_port=tgi0102030405,udp,tp_dst=68,actions=drop",
            "arp,arp_spa=10.9.0.2,arp_sha=02:01:02:03:04:05,actions=NORMAL",
            "ip,nw_src=10.9.0.2,actions=NORMAL",
            "priority=100,in_port=tgi0102030405,actions=drop",
            "in_port=tg-dhcp,dl_vlan=5,dl_dst=02:01:02:03:04:05,udp,tp_src=67,tp_dst=68,actions=strip_vlan,output:tgi0102030405",
            "priority=100,in_port=tg-dhcp,actions=drop",
            "priority=0,actions=drop",
            "priority=50,in_port=tgr0102030405,actions=NORMAL",
            "priority=50,in_port=eth1,actions=NORMAL",
            "priority=60,in_port=eth1,dl_src=02:01:02:03:04:05,actions=drop",
            "mod_nw_src:169.254.192.4,output:tgmeta",
            "priority=100,in_port=tgmeta,actions=drop",
        ] {
            assert!(f.contains(want), "{want}\n{f}");
        }
    }

    /// Whoever answers at the metadata service's address gives a guest what it runs as root: a request
    /// that does not go to the node's service goes nowhere, on a provider network least of all.
    #[test]
    fn a_request_to_the_metadata_address_never_leaves_the_node() {
        let port = |client| Port {
            name: "tgi0102030405".into(),
            segment: Uuid::now_v7(),
            tag: 5,
            role: Role::Instance {
                network: Uuid::now_v7(),
                mac: [2, 1, 2, 3, 4, 5],
                ip: Ipv4Addr::new(10, 9, 0, 2),
                client,
            },
        };
        for (client, meta) in [
            (None, true),
            (None, false),
            (Some(3), false),
            (Some(3), true),
        ] {
            let f = flows(&[port(client)], &["eth1".into()], &[], meta);
            let priority = |what: &str| {
                let line = f.lines().find(|l| l.contains(what))?;
                let p = line.strip_prefix("priority=")?.split_once(',')?.0;
                p.parse::<u32>().ok()
            };
            // Whatever frame it comes in.
            let dropped = priority("in_port=tgi0102030405,ip,nw_dst=169.254.169.254,actions=drop");
            let leaves = priority(",ip,nw_src=10.9.0.2,actions=NORMAL");
            assert!(dropped.unwrap() > leaves.unwrap(), "{f}");
            let served = priority("nw_dst=169.254.169.254,tp_dst=80,actions=mod_dl_src");
            assert_eq!(served.is_some(), client.is_some() && meta);
            assert!(served.is_none_or(|s| s > dropped.unwrap()), "{f}");
        }
    }

    #[test]
    fn uplinks_the_host_uses() {
        let addrs = r#"[
          {"ifname":"eth0","addr_info":[{"local":"10.20.30.5","scope":"global"}]},
          {"ifname":"eth1","addr_info":[{"local":"fe80::1","scope":"link"}]},
          {"ifname":"eth2","addr_info":[]},
          {"ifname":"eth2.100","link":"eth2","addr_info":[{"local":"10.1.0.5","scope":"global"}]},
          {"ifname":"eth3","master":"bond0","addr_info":[]},
          {"ifname":"bond0","master":"br0","addr_info":[]},
          {"ifname":"br0.7","link":"br0","addr_info":[{"local":"fd00::5","scope":"global"}]}
        ]"#;
        assert!(host_uses(addrs, "eth0"));
        assert!(!host_uses(addrs, "eth1"), "a link-local address only");
        assert!(host_uses(addrs, "eth2"), "a VLAN over it has an address");
        assert!(
            host_uses(addrs, "eth3"),
            "a VLAN over the bridge over its bond has an (IPv6) address"
        );
        assert!(host_uses("not json", "eth1"));
    }

    #[test]
    fn ports_from_ovs() {
        let u = Uuid::now_v7();
        let json = format!(
            r#"{{"data":[["br-int",["set",[]],["map",[]]],["tgi0102030405",5,["map",[["{NETWORK_KEY}","{u}"],["{META_KEY}","12"]]]],["eth1",["set",[]],["map",[["{UPLINK_KEY}","physnet1"]]]],["eth2",["set",[]],["map",[["other","x"]]]]],"headings":["name","tag","external_ids"]}}"#
        );
        let p = parse_ports(&json).unwrap();
        assert_eq!(p.len(), 4);
        assert_eq!(p[0].tag, None);
        assert_eq!(
            p[1],
            OvsPort {
                name: "tgi0102030405".into(),
                tag: Some(5),
                network: Some(u),
                uplink: None,
                meta: Some(12),
            }
        );
        assert_eq!(p[2].uplink.as_deref(), Some("physnet1"));
        assert_eq!(
            (p[3].network.is_none(), p[3].uplink.is_none()),
            (true, true)
        );
    }

    /// A command whose start hangs (a namespace's thread that never answers) is given up within
    /// the same bound as one that hangs once started.
    #[tokio::test(start_paused = true)]
    async fn a_start_that_hangs_is_given_up() {
        let start = std::future::pending::<Result<tokio::process::Child, String>>();
        let e = output("/usr/sbin/nft", &["-f", "-"], None, start)
            .await
            .unwrap_err();
        assert_eq!(
            e,
            format!("/usr/sbin/nft: no answer in {COMMAND_TIMEOUT:?}")
        );
    }

    /// A child that a hung start makes only after the timeout fired (as `netns::spawn`'s
    /// thread would) goes to a receiver that is gone: it is dropped, so killed, and reaped.
    #[tokio::test(start_paused = true)]
    async fn a_child_made_after_the_timeout_is_killed_and_reaped() {
        let runtime = tokio::runtime::Handle::current();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (pid_tx, pid_rx) = std::sync::mpsc::channel::<u32>();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            released.recv().unwrap();
            let _in_runtime = runtime.enter();
            let mut cmd = command("/bin/sleep", &["60"], false);
            let child = cmd.spawn().unwrap();
            pid_tx.send(child.id().unwrap()).unwrap();
            // The receiver is gone: the child comes back and is dropped here.
            assert!(tx.send(child).is_err());
        });
        let start = async { rx.await.map_err(|e| e.to_string()) };
        let e = output("/bin/sleep", &["60"], None, start)
            .await
            .unwrap_err();
        assert!(e.contains("no answer in"), "{e}");
        release.send(()).unwrap();
        let pid = pid_rx.recv().unwrap();
        thread.join().unwrap();
        // Real time from here: the runtime's driver reaps it.
        tokio::time::resume();
        // A zombie (state Z in its `stat`: killed, not reaped) keeps its `/proc` entry, so the
        // wait goes on through it: only an entry gone is reaped.
        let proc = std::path::PathBuf::from(format!("/proc/{pid}"));
        for _ in 0..500 {
            if !proc.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            !proc.exists(),
            "pid {pid} still there (killed but not reaped, or not killed)"
        );
    }

    /// A host of files only, under a directory; it has no units, runs nothing, and notes what it was
    /// asked to.
    /// Its writes fail with `fail`, and it has the bridge with `bridge`.
    #[derive(Default)]
    struct Files {
        bridge: bool,
        leases: PathBuf,
        metadata: PathBuf,
        fail: bool,
        asked: std::sync::Mutex<Vec<String>>,
    }

    impl Files {
        fn write(&self, path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
            if self.fail {
                return Err(std::io::Error::other("read-only"));
            }
            std::fs::write(path, data)
        }
    }

    impl Host for Files {
        async fn run(&self, p: &str, args: &[&str], _: Option<&[u8]>) -> Result<String, String> {
            let asked = format!("{p} {}", args.join(" "));
            self.asked.lock().unwrap().push(asked);
            if p == crate::qemu::SYSTEMCTL && args.first() == Some(&"show") {
                return Ok("inactive\n".into());
            }
            Err("runs nothing".into())
        }

        async fn run_in(
            &self,
            _: &str,
            _: &str,
            _: &[&str],
            _: Option<&[u8]>,
        ) -> Result<String, String> {
            Err("runs nothing".into())
        }

        async fn sysctl_in(&self, _: &str, _: &[(&str, &str)]) -> Result<(), String> {
            Err("runs nothing".into())
        }

        fn has_link(&self, name: &str) -> bool {
            self.bridge && name == BRIDGE
        }

        fn write_leases(&self, leases: &[u8]) -> std::io::Result<()> {
            self.write(&self.leases, leases)
        }

        fn leases_path(&self) -> &std::path::Path {
            &self.leases
        }

        fn write_metadata(&self, index: &[u8]) -> std::io::Result<()> {
            self.write(&self.metadata, index)
        }

        fn write_guest(&self, name: &str, contents: &[u8]) -> std::io::Result<()> {
            self.write(&self.metadata.with_file_name(name), contents)
        }

        fn metadata_path(&self) -> &std::path::Path {
            &self.metadata
        }
    }

    /// The bridge is in secure fail mode from the one command that makes it: it forwards nothing
    /// before its flows are there. Nothing more is set up when that command fails.
    #[tokio::test]
    async fn the_bridge_is_made_in_secure_fail_mode() {
        let mut ovs = Ovs::new(Files::default(), None);
        ovs.base().await.unwrap_err();
        assert!(!ovs.based);
        let bridge =
            format!("{VSCTL} --may-exist add-br {BRIDGE} -- set Bridge {BRIDGE} fail-mode=secure");
        assert_eq!(*ovs.host.asked.lock().unwrap(), [bridge]);
    }

    /// A pass that failed is not done until a later one went through, also once no instance has a
    /// network: ports may be left. A node that never had one has nothing to do.
    #[tokio::test]
    async fn a_failed_pass_is_tried_again_without_instances() {
        let nets = NodeNetworks::default();
        let mut ovs = Ovs::new(Files::default(), None);
        assert!(ovs.apply(&[], &nets).await);
        ovs.based = true;
        for _ in 0..2 {
            assert!(!ovs.apply(&[], &nets).await);
        }
    }

    /// An agent that has just started looks at the switch that is there, also when no instance has a
    /// network: the ports of one that ended meanwhile may be left in it (#571).
    #[tokio::test]
    async fn a_bridge_left_from_before_is_looked_at_without_instances() {
        let host = Files {
            bridge: true,
            ..Default::default()
        };
        let mut ovs = Ovs::new(host, None);
        let done = ovs.apply(&[], &NodeNetworks::default()).await;
        assert!(!done, "the host runs nothing, so nothing was looked at");
        assert!(!ovs.host.asked.lock().unwrap().is_empty());
    }

    /// Emptying the tables, as the node stops running its instance side: those left by an earlier
    /// run are emptied by a datapath never set up in this one; none is made where there is none,
    /// and the temporary file of a write cut short is removed; a write that fails is an error,
    /// the table left as it was.
    #[tokio::test]
    async fn the_tables_are_emptied_whatever_was_set_up() {
        let dir = tempfile::tempdir().unwrap();
        let files = |fail| Files {
            leases: dir.path().join("leases.json"),
            metadata: dir.path().join("table.json"),
            fail,
            ..Default::default()
        };
        // A first write cut short leaves only its temporary file, user data in it.
        std::fs::write(dir.path().join("table.tmp"), b"{\"10.0.0.2\":{}}").unwrap();
        let mut none = Ovs::new(files(false), None);
        none.clear().await.unwrap();
        assert!(!dir.path().join("leases.json").exists());
        assert!(!dir.path().join("table.json").exists());
        assert!(!dir.path().join("table.tmp").exists(), "left data removed");

        let left = br#"{"10.0.0.2":{"user_data":"secret"}}"#;
        std::fs::write(dir.path().join("leases.json"), br#"[{"tag":1}]"#).unwrap();
        std::fs::write(dir.path().join("table.json"), left).unwrap();
        let mut failing = Ovs::new(files(true), None);
        let e = failing.clear().await.unwrap_err();
        assert!(
            e.contains("DHCP leases") && e.contains("metadata index"),
            "{e}"
        );
        assert_eq!(std::fs::read(dir.path().join("table.json")).unwrap(), left);

        let mut fresh = Ovs::new(files(false), None);
        assert!(!fresh.based);
        fresh.clear().await.unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("leases.json")).unwrap(),
            b"[]"
        );
        assert_eq!(
            std::fs::read(dir.path().join("table.json")).unwrap(),
            br#"{"version":1,"ports":{}}"#
        );
    }

    type SwitchPort = (Option<u16>, BTreeMap<String, String>);

    /// A node with a switch, a metadata service and instances with one interface each, all of it
    /// pretended but for the files in `dir`. It notes in `done` what matters for the metadata service.
    struct Node {
        dir: tempfile::TempDir,
        index: PathBuf,
        /// The ports of the switch, with their tag and external ids.
        ports: Mutex<BTreeMap<String, SwitchPort>>,
        /// The flows it has, and those it had before them.
        flows: Mutex<String>,
        flows_before: Mutex<String>,
        runs: AtomicBool,
        stop_fails: AtomicBool,
        guest_fails: AtomicBool,
        leases_fail: AtomicBool,
        index_fails: AtomicBool,
        /// Adding or removing an instance's port does not come back: a pass is cut short there.
        hangs: AtomicBool,
        done: Mutex<Vec<&'static str>>,
    }

    impl Node {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            Self {
                index: dir.path().join("table.json"),
                dir,
                ports: Mutex::default(),
                flows: Mutex::default(),
                flows_before: Mutex::default(),
                runs: AtomicBool::new(false),
                stop_fails: AtomicBool::new(false),
                guest_fails: AtomicBool::new(false),
                leases_fail: AtomicBool::new(false),
                index_fails: AtomicBool::new(false),
                hangs: AtomicBool::new(false),
                done: Mutex::default(),
            }
        }

        fn did(&self, what: &'static str) {
            self.done.lock().unwrap().push(what);
        }

        /// What was done since this was asked last.
        fn done(&self) -> Vec<&'static str> {
            std::mem::take(&mut self.done.lock().unwrap())
        }

        /// The client number that `inst` has flows for.
        fn number(&self, inst: &Instance) -> Option<u16> {
            Self::number_in(&self.flows.lock().unwrap(), inst)
        }

        fn number_in(flows: &str, inst: &Instance) -> Option<u16> {
            let to = format!("in_port={},", port_name(inst.metadata.uid, 0));
            let own = flows
                .lines()
                .find(|l| l.contains(&to) && l.contains("mod_nw_src:169.254."))?;
            (0..100).find(|i| own.contains(&format!("mod_nw_src:{},", metadata::client(*i))))
        }

        /// The files beside the index.
        fn files(&self) -> BTreeSet<String> {
            std::fs::read_dir(self.dir.path())
                .unwrap()
                .map(|f| f.unwrap().file_name().into_string().unwrap())
                .filter(|f| f != "table.json")
                .collect()
        }

        fn index(&self) -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&self.index).unwrap()).unwrap()
        }
    }

    impl Node {
        /// [`Host::run`], done at once.
        fn does(&self, prog: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<String, String> {
            let mut ports = self.ports.lock().unwrap();
            let unit = metadata::META_UNIT;
            match (prog, args) {
                (VSCTL, ["--format=json", ..]) => {
                    let row = |(name, (tag, ids)): (&String, &SwitchPort)| {
                        let ids: Vec<(&String, &String)> = ids.iter().collect();
                        serde_json::json!([name, tag, ["map", ids]])
                    };
                    let data: Vec<_> = ports.iter().map(row).collect();
                    return Ok(serde_json::json!({ "data": data }).to_string());
                }
                (VSCTL, ["--may-exist", "add-port", BRIDGE, name, rest @ ..]) => {
                    let (tag, ids) = ports.entry((*name).to_owned()).or_default();
                    for a in rest {
                        if let Some(t) = a.strip_prefix("tag=") {
                            *tag = t.parse().ok();
                        }
                        if let Some((k, v)) = a
                            .strip_prefix("external_ids:")
                            .and_then(|a| a.split_once('='))
                        {
                            ids.insert(k.to_owned(), v.to_owned());
                        }
                    }
                    if let [.., "remove", "Port", _, "external_ids", key] = rest {
                        ids.remove(*key);
                    }
                }
                (VSCTL, ["--if-exists", "del-port", BRIDGE, name]) => {
                    ports.remove(*name);
                }
                (OFCTL, [_, "replace-flows", ..]) => {
                    let flows = String::from_utf8(stdin.unwrap().to_vec()).unwrap();
                    if flows.contains("mod_nw_src:169.254.") {
                        self.did("flows");
                    }
                    let before = std::mem::replace(&mut *self.flows.lock().unwrap(), flows);
                    *self.flows_before.lock().unwrap() = before;
                }
                (crate::qemu::SYSTEMCTL, ["show", .., u]) => {
                    let runs = *u == unit && self.runs.load(SeqCst);
                    return Ok(if runs { "active\n" } else { "inactive\n" }.into());
                }
                (crate::qemu::SYSTEMCTL, ["stop", u]) if *u == unit => {
                    if self.stop_fails.load(SeqCst) {
                        return Err("it does not end".into());
                    }
                    self.runs.store(false, SeqCst);
                    self.did("stop");
                }
                (crate::qemu::SYSTEMD_RUN, _) if args.contains(&"metadata-server") => {
                    self.runs.store(true, SeqCst);
                    self.did("start");
                }
                _ => {}
            }
            Ok(String::new())
        }
    }

    impl Host for Node {
        async fn run(
            &self,
            prog: &str,
            args: &[&str],
            stdin: Option<&[u8]>,
        ) -> Result<String, String> {
            let done = self.does(prog, args, stdin);
            if let (VSCTL, [_, "add-port" | "del-port", _, port, ..]) = (prog, args)
                && port.starts_with("tgi")
                && self.hangs.load(SeqCst)
            {
                std::future::pending::<()>().await;
            }
            done
        }

        async fn run_in(
            &self,
            _: &str,
            _: &str,
            args: &[&str],
            _: Option<&[u8]>,
        ) -> Result<String, String> {
            let json = args.first() == Some(&"-j");
            Ok(if json { "[]" } else { "" }.into())
        }

        async fn sysctl_in(&self, _: &str, _: &[(&str, &str)]) -> Result<(), String> {
            Ok(())
        }

        fn has_link(&self, _: &str) -> bool {
            true
        }

        fn write_leases(&self, _: &[u8]) -> std::io::Result<()> {
            if self.leases_fail.load(SeqCst) {
                return Err(std::io::Error::other("no space"));
            }
            Ok(())
        }

        fn leases_path(&self) -> &std::path::Path {
            std::path::Path::new("/nonexistent")
        }

        fn write_metadata(&self, index: &[u8]) -> std::io::Result<()> {
            if self.index_fails.load(SeqCst) {
                return Err(std::io::Error::other("no space"));
            }
            self.did("index");
            write_atomic(&self.index, index, 0o750, 0o640, None)
        }

        fn write_guest(&self, name: &str, contents: &[u8]) -> std::io::Result<()> {
            if self.guest_fails.load(SeqCst) {
                return Err(std::io::Error::other("no space"));
            }
            self.did("file");
            write_atomic(
                &self.index.with_file_name(name),
                contents,
                0o750,
                0o640,
                None,
            )
        }

        fn metadata_path(&self) -> &std::path::Path {
            &self.index
        }
    }

    fn object<T: serde::de::DeserializeOwned>(
        name: &str,
        generation: u64,
        spec: serde_json::Value,
        status: serde_json::Value,
    ) -> T {
        let scope = torngat_api::Scope::Project {
            org: torngat_api::Name::new("acme").unwrap(),
            project: torngat_api::Name::new("web").unwrap(),
        };
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": name, "scope": scope, "uid": uid_of(name), "generation": generation},
            "spec": spec, "status": status}))
        .unwrap()
    }

    fn uid_of(name: &str) -> Uuid {
        let mut b = [0; 16];
        b[16 - name.len()..].copy_from_slice(name.as_bytes());
        Uuid::from_bytes(b)
    }

    /// Networks with one, "lan", and an instance `name` on it with address 10.9.0.`ip`.
    fn lan() -> NodeNetworks {
        let private = serde_json::json!({"private": {"cidr": "10.9.0.0/24"}});
        NodeNetworks {
            networks: vec![object("lan", 1, private, serde_json::json!({}))],
            ..Default::default()
        }
    }

    fn vm(name: &str, generation: u64, ip: u8) -> Instance {
        let interface = serde_json::json!({"network": "lan", "network_uid": uid_of("lan"),
            "mac": torngat_api::network::mac_of(uid_of(name), 0), "ip": format!("10.9.0.{ip}")});
        object(
            name,
            generation,
            serde_json::json!({"vcpus": 1, "memory_mib": 64, "interfaces": [{"network": "lan"}]}),
            serde_json::json!({"interfaces": [interface]}),
        )
    }

    /// As the agent does with what it fetched.
    fn give(ovs: &mut Ovs<Node>, inst: &Instance) {
        let config = GuestConfig {
            generation: inst.metadata.generation,
            ..Default::default()
        };
        ovs.write_guest(inst, &config);
    }

    fn datapath() -> Ovs<Node> {
        Ovs::new(Node::new(), Some("/usr/bin/torngatd".into()))
    }

    /// No answer until its file is there, rather than "not found", after which a guest goes on
    /// without its keys and user data. The other guests have theirs meanwhile.
    #[tokio::test]
    async fn a_port_has_no_metadata_flows_before_its_file_is_there() {
        let (mut ovs, nets) = (datapath(), lan());
        let (a, b) = (vm("a", 1, 2), vm("b", 1, 3));
        let both = [a.clone(), b.clone()];
        assert_eq!(ovs.guests.lacking(&both).len(), 2);
        give(&mut ovs, &a);
        assert!(ovs.apply(&both, &nets).await);
        assert!(ovs.host.number(&a).is_some());
        assert_eq!(ovs.host.number(&b), None);
        assert_eq!(ovs.guests.lacking(&both), [&both[1]]);
        assert_eq!(ovs.host.index()["ports"].as_object().unwrap().len(), 1);
        // The rest of its network is there.
        let own = format!("in_port={},", port_name(b.metadata.uid, 0));
        assert!(ovs.host.flows.lock().unwrap().contains(&own));

        give(&mut ovs, &b);
        assert!(ovs.apply(&both, &nets).await);
        assert!(ovs.host.number(&a).is_some() && ovs.host.number(&b).is_some());
        assert!(ovs.guests.lacking(&both).is_empty());
    }

    /// A file of an older generation can hold a key that was removed since: it is not served, nor
    /// kept, when the new one cannot be written. The next pass tries again.
    #[tokio::test]
    async fn an_older_generation_is_never_served_for_a_newer_one() {
        let (mut ovs, nets) = (datapath(), lan());
        let (old, new, b) = (vm("a", 1, 2), vm("a", 2, 2), vm("b", 1, 3));
        give(&mut ovs, &old);
        give(&mut ovs, &b);
        assert!(ovs.apply(&[old.clone(), b.clone()], &nets).await);
        let file = |i: &Instance| ovs_file(i);
        assert_eq!(ovs.host.files(), BTreeSet::from([file(&old), file(&b)]));

        // Not fetched yet.
        let now = [new.clone(), b.clone()];
        ovs.forget_guests(&now);
        assert_eq!(ovs.guests.lacking(&now), [&now[0]]);
        assert_eq!(ovs.host.files(), BTreeSet::from([file(&b)]));
        assert!(ovs.apply(&now, &nets).await);
        assert_eq!(ovs.host.number(&new), None);
        // Not written.
        ovs.host.guest_fails.store(true, SeqCst);
        give(&mut ovs, &new);
        assert!(ovs.apply(&now, &nets).await);
        assert_eq!(ovs.host.number(&new), None);
        assert!(ovs.host.number(&b).is_some(), "the other is served");
        assert_eq!(ovs.host.files(), BTreeSet::from([file(&b)]));
        assert_eq!(ovs.guests.lacking(&now), [&now[0]]);

        ovs.host.guest_fails.store(false, SeqCst);
        give(&mut ovs, &new);
        assert!(ovs.apply(&now, &nets).await);
        assert!(ovs.host.number(&new).is_some());
        assert_eq!(ovs.host.files(), BTreeSet::from([file(&new), file(&b)]));
    }

    fn ovs_file(i: &Instance) -> String {
        let (uid, generation) = (i.metadata.uid, i.metadata.generation);
        Guest { uid, generation }.file()
    }

    /// A service from before this agent does not know this index, and would go on with the one it has
    /// for client numbers given anew: it has ended before the index and the flows are there. While it
    /// does not end, no port has metadata flows; the rest is set.
    #[tokio::test]
    async fn the_service_of_before_ends_first() {
        let (mut ovs, nets) = (datapath(), lan());
        let a = [vm("a", 1, 2)];
        ovs.host.runs.store(true, SeqCst);
        ovs.host.stop_fails.store(true, SeqCst);
        std::fs::write(&ovs.host.index, b"of before").unwrap();
        give(&mut ovs, &a[0]);
        for _ in 0..2 {
            assert!(!ovs.apply(&a, &nets).await);
            assert_eq!(ovs.host.number(&a[0]), None);
            assert!(ovs.host.flows.lock().unwrap().contains("in_port=tgi"));
        }
        assert_eq!(std::fs::read(&ovs.host.index).unwrap(), b"of before");
        assert_eq!(ovs.host.done(), ["file"]);

        ovs.host.stop_fails.store(false, SeqCst);
        assert!(ovs.apply(&a, &nets).await);
        assert_eq!(ovs.host.done(), ["stop", "index", "flows", "start"]);
        // Its own service stays, and nothing is written again.
        assert!(ovs.apply(&a, &nets).await);
        assert_eq!(ovs.host.done(), ["flows", "flows"]);
    }

    /// An answer that stalled as its guest was deleted is not sent on to the next guest: its client
    /// number rests until no answer to it can be left.
    #[tokio::test(start_paused = true)]
    async fn a_freed_client_number_rests() {
        let (mut ovs, nets) = (datapath(), lan());
        let (a, b, c) = (vm("a", 1, 2), vm("b", 1, 3), vm("c", 1, 4));
        for i in [&a, &b, &c] {
            give(&mut ovs, i);
        }
        assert!(ovs.apply(std::slice::from_ref(&a), &nets).await);
        let first = ovs.host.number(&a).unwrap();
        // In the same pass, and in a later one.
        assert!(ovs.apply(std::slice::from_ref(&b), &nets).await);
        let second = ovs.host.number(&b).unwrap();
        assert_ne!(second, first);
        tokio::time::advance(metadata::REST - std::time::Duration::from_secs(1)).await;
        let both = [b.clone(), c.clone()];
        assert!(ovs.apply(&both, &nets).await);
        let third = ovs.host.number(&c).unwrap();
        assert!(third != first && third != second);
        assert_eq!(ovs.host.number(&b), Some(second), "it keeps its own");
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        assert!(ovs.apply(&[b, c, a.clone()], &nets).await);
        assert_eq!(ovs.host.number(&a), Some(first));
    }

    /// Passes that end after their port changes and before the index is written, by a failure or cut
    /// short as the session ends, leave an index of before. The next instance to get a client number
    /// in it is another customer's: it is not served by that index, whatever its port looks like.
    #[tokio::test(start_paused = true)]
    async fn an_index_of_before_answers_no_port_that_came_since() {
        for cut in [true, false] {
            let (mut ovs, nets) = (datapath(), lan());
            let (gone, new) = (vm("a", 1, 2), [vm("b", 1, 3)]);
            give(&mut ovs, &gone);
            assert!(ovs.apply(std::slice::from_ref(&gone), &nets).await);
            let number = ovs.host.number(&gone).unwrap();
            let index = ovs.host.index();

            ovs.host.hangs.store(cut, SeqCst);
            ovs.host.leases_fail.store(true, SeqCst);
            for instances in [&[][..], &new] {
                let pass = ovs.apply(instances, &nets);
                let ended = tokio::time::timeout(std::time::Duration::from_secs(1), pass).await;
                assert_eq!(ended.is_err(), cut);
                assert!(!ended.unwrap_or(false));
                tokio::time::advance(metadata::REST).await;
                give(&mut ovs, &new[0]);
            }
            let port = port_name(new[0].metadata.uid, 0);
            assert_eq!(
                ovs.host.ports.lock().unwrap()[&port].1[META_KEY],
                number.to_string(),
                "the number of the one that is gone"
            );
            assert_eq!(ovs.host.index(), index);

            // Its port is as it should be from here, the index is not.
            ovs.host.hangs.store(false, SeqCst);
            assert!(!ovs.apply(&new, &nets).await);
            assert_eq!(ovs.host.number(&new[0]), None, "cut short: {cut}");
            ovs.host.leases_fail.store(false, SeqCst);
            assert!(ovs.apply(&new, &nets).await);
            assert_eq!(ovs.host.number(&new[0]), Some(number));
        }
    }

    /// Nor is an instance served its own older data by the index of before, for the time a pass takes.
    #[tokio::test]
    async fn an_index_of_before_answers_no_newer_generation() {
        let (mut ovs, nets) = (datapath(), lan());
        let (a, b) = (vm("a", 1, 2), vm("b", 1, 3));
        give(&mut ovs, &a);
        give(&mut ovs, &b);
        assert!(ovs.apply(&[a, b.clone()], &nets).await);
        let now = [vm("a", 2, 2), b];
        give(&mut ovs, &now[0]);
        assert!(ovs.apply(&now, &nets).await);
        let first = ovs.host.flows_before.lock().unwrap().clone();
        assert_eq!(Node::number_in(&first, &now[0]), None);
        assert!(Node::number_in(&first, &now[1]).is_some());
        assert!(ovs.host.number(&now[0]).is_some());
    }

    /// What fails for another reason (here the leases) and lasts does not take the metadata from the
    /// ports that stay as they are. One that came since waits, and one that changed.
    #[tokio::test]
    async fn an_unrelated_failure_leaves_the_others_their_metadata() {
        let (mut ovs, nets) = (datapath(), lan());
        let (a, b) = (vm("a", 1, 2), vm("b", 1, 3));
        give(&mut ovs, &a);
        give(&mut ovs, &b);
        assert!(ovs.apply(&[a.clone(), b.clone()], &nets).await);
        let number = ovs.host.number(&a);
        assert!(number.is_some());
        let index = ovs.host.index();

        ovs.host.leases_fail.store(true, SeqCst);
        let now = [a.clone(), vm("b", 2, 3), vm("c", 1, 4)];
        give(&mut ovs, &now[1]);
        give(&mut ovs, &now[2]);
        for _ in 0..3 {
            assert!(!ovs.apply(&now, &nets).await);
            assert_eq!(ovs.host.number(&a), number);
            assert_eq!(ovs.host.number(&now[1]), None);
            assert_eq!(ovs.host.number(&now[2]), None);
        }
        assert_eq!(ovs.host.index(), index);

        ovs.host.leases_fail.store(false, SeqCst);
        assert!(ovs.apply(&now, &nets).await);
        assert_eq!(ovs.host.number(&a), number);
        assert!(now.iter().all(|i| ovs.host.number(i).is_some()));
    }

    /// Nor does an index that cannot be written for a while cost more than that while.
    #[tokio::test]
    async fn an_index_not_written_is_written_again() {
        let (mut ovs, nets) = (datapath(), lan());
        let a = [vm("a", 1, 2)];
        give(&mut ovs, &a[0]);
        assert!(ovs.apply(&a, &nets).await);
        let index = ovs.host.index();

        let now = [vm("a", 2, 2)];
        give(&mut ovs, &now[0]);
        ovs.host.index_fails.store(true, SeqCst);
        for _ in 0..2 {
            assert!(!ovs.apply(&now, &nets).await);
            assert_eq!(ovs.host.number(&now[0]), None);
        }
        // What it was before: the one on disk is not taken for known.
        give(&mut ovs, &a[0]);
        assert!(!ovs.apply(&a, &nets).await);
        assert_eq!(ovs.host.number(&a[0]), None);
        assert_eq!(ovs.host.index(), index);
        ovs.host.index_fails.store(false, SeqCst);
        assert!(ovs.apply(&a, &nets).await);
        assert!(ovs.host.number(&a[0]).is_some());
    }

    /// Also when its port left the switch outside a pass, or was left out for want of a VLAN tag.
    #[tokio::test]
    async fn a_client_number_rests_however_its_port_went() {
        for vanished in [true, false] {
            let (mut ovs, nets) = (datapath(), lan());
            let (a, b) = (vm("a", 1, 2), vm("b", 1, 3));
            give(&mut ovs, &a);
            give(&mut ovs, &b);
            assert!(ovs.apply(std::slice::from_ref(&a), &nets).await);
            let first = ovs.host.number(&a).unwrap();
            if vanished {
                ovs.host.ports.lock().unwrap().clear();
            } else {
                let foreign = |t: u16| (format!("x{t}"), (Some(t), BTreeMap::new()));
                let all = (1..=4094).map(foreign);
                ovs.host.ports.lock().unwrap().extend(all);
                assert!(ovs.apply(std::slice::from_ref(&a), &nets).await);
                assert_eq!(ovs.host.number(&a), None);
                let mut ports = ovs.host.ports.lock().unwrap();
                ports.retain(|n, _| !n.starts_with('x'));
            }
            assert!(ovs.apply(std::slice::from_ref(&b), &nets).await);
            assert_ne!(ovs.host.number(&b).unwrap(), first, "vanished: {vanished}");
        }
    }

    /// Files that an agent before this one left, whole or cut short, go at the first pass, whatever
    /// it had got to; nothing else in the directory does. An instance's go with it.
    #[tokio::test]
    async fn only_the_files_of_the_instances_here_stay() {
        let (mut ovs, nets) = (datapath(), lan());
        let (a, b) = (vm("a", 3, 2), vm("b", 1, 3));
        let dir = ovs.host.dir.path().to_owned();
        for left in [ovs_file(&vm("a", 2, 2)), ovs_file(&vm("gone", 1, 9))] {
            std::fs::write(dir.join(left), b"left").unwrap();
        }
        std::fs::write(dir.join(format!("{}.tmp", uid_of("gone"))), b"cut").unwrap();
        std::fs::write(dir.join("other"), b"not ours").unwrap();
        give(&mut ovs, &a);
        give(&mut ovs, &b);
        assert!(ovs.apply(&[a.clone(), b.clone()], &nets).await);
        let other = "other".to_owned();
        assert_eq!(
            ovs.host.files(),
            BTreeSet::from([ovs_file(&a), ovs_file(&b), other.clone()])
        );
        ovs.forget_guests(std::slice::from_ref(&a));
        assert_eq!(ovs.host.files(), BTreeSet::from([ovs_file(&a), other]));
        assert!(ovs.guests.lacking(std::slice::from_ref(&a)).is_empty());
        assert!(ovs.apply(std::slice::from_ref(&a), &nets).await);
    }

    /// A file of before that cannot be removed holds up neither the pass nor the others' removal: no
    /// index names it. Emptying the tables does say so: the agent then stays to try again.
    #[tokio::test]
    async fn a_file_that_stays_does_not_hold_up_the_pass() {
        let (mut ovs, nets) = (datapath(), lan());
        let a = [vm("a", 1, 2)];
        let dir = ovs.host.dir.path().to_owned();
        let stays = ovs_file(&vm("gone", 1, 9));
        std::fs::create_dir(dir.join(&stays)).unwrap();
        for i in 0..20 {
            std::fs::write(dir.join(ovs_file(&vm(&format!("x{i}"), 1, 9))), b"left").unwrap();
        }
        give(&mut ovs, &a[0]);
        for _ in 0..2 {
            assert!(ovs.apply(&a, &nets).await);
            assert!(ovs.host.number(&a[0]).is_some());
            let files = BTreeSet::from([ovs_file(&a[0]), stays.clone()]);
            assert_eq!(ovs.host.files(), files);
        }
        assert_eq!(
            ovs.host.done(),
            ["file", "index", "flows", "start", "flows", "flows"]
        );
        assert!(ovs.clear().await.unwrap_err().contains(&stays));
    }

    /// Emptied, nothing of an instance is left; a pass after that fetches and writes all again.
    #[tokio::test]
    async fn emptied_the_metadata_can_be_filled_again() {
        let (mut ovs, nets) = (datapath(), lan());
        let a = [vm("a", 1, 2)];
        give(&mut ovs, &a[0]);
        assert!(ovs.apply(&a, &nets).await);
        ovs.clear().await.unwrap();
        assert!(ovs.host.files().is_empty());
        assert!(ovs.host.index()["ports"].as_object().unwrap().is_empty());
        assert_eq!(ovs.guests.lacking(&a), [&a[0]]);
        assert!(ovs.apply(&a, &nets).await);
        assert_eq!(ovs.host.number(&a[0]), None);
        give(&mut ovs, &a[0]);
        assert!(ovs.apply(&a, &nets).await);
        assert!(ovs.host.number(&a[0]).is_some());
        assert_eq!(ovs.host.files(), BTreeSet::from([ovs_file(&a[0])]));
    }

    /// An agent that serves no instances any more ends a service of before, which could keep the data of
    /// the last ones in memory; while it cannot, it says so, and the files go all the same.
    #[tokio::test]
    async fn emptied_a_service_of_before_is_gone() {
        let mut ovs = datapath();
        ovs.host.runs.store(true, SeqCst);
        ovs.host.stop_fails.store(true, SeqCst);
        std::fs::write(&ovs.host.index, b"of before").unwrap();
        let left = ovs.host.dir.path().join(ovs_file(&vm("a", 1, 2)));
        std::fs::write(&left, b"left").unwrap();
        let e = ovs.clear().await.unwrap_err();
        assert!(e.contains("cannot be stopped"), "{e}");
        assert!(ovs.host.files().is_empty());
        assert!(ovs.host.index()["ports"].as_object().unwrap().is_empty());
        ovs.host.stop_fails.store(false, SeqCst);
        ovs.clear().await.unwrap();
        assert!(!ovs.host.runs.load(SeqCst));
    }

    /// A change of one instance writes its file and the index, not what the others have.
    #[tokio::test]
    async fn a_change_of_one_instance_writes_its_own_file() {
        let (mut ovs, nets) = (datapath(), lan());
        let (a, b) = (vm("a", 1, 2), vm("b", 1, 3));
        give(&mut ovs, &a);
        give(&mut ovs, &b);
        assert!(ovs.apply(&[a, b.clone()], &nets).await);
        ovs.host.done();
        let now = [vm("a", 2, 2), b];
        ovs.forget_guests(&now);
        for i in ovs.guests.lacking(&now) {
            give(&mut ovs, i);
        }
        assert!(ovs.apply(&now, &nets).await);
        assert_eq!(ovs.host.done(), ["file", "flows", "index", "flows"]);
    }

    /// Q58 b: the metadata table gets its group from its directory (set-group-id, made by the
    /// agent's unit), never from a chown: the agent has no `CAP_CHOWN`. A directory that is not as
    /// the unit makes it (missing, not set-group-id, of another group) is refused, and neither made
    /// nor changed.
    #[test]
    fn the_metadata_table_gets_its_group_from_its_directory() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("meta");
        let path = dir.join("table.json");
        let gid = rustix::process::getegid().as_raw();
        let write = |gid| write_atomic(&path, b"{}", 0o750, 0o640, Some(gid));
        let mode =
            |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert!(write(gid).is_err(), "missing");
        assert!(!dir.exists(), "made");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(write(gid).is_err(), "not set-group-id");
        assert_eq!(mode(&dir), 0o750, "changed");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2750)).unwrap();
        assert!(write(gid.wrapping_add(1)).is_err(), "of another group");
        assert!(!path.exists() && !tmp_of(&path).exists());
        write(gid).unwrap();
        let m = std::fs::metadata(&path).unwrap();
        assert_eq!((m.gid(), mode(&path)), (gid, 0o640));
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        assert_eq!(mode(&dir), 0o2750);
    }

    /// The metadata table's directory must be the agent's own user's: one of another owner, as
    /// the unit makes it otherwise, is refused.
    #[test]
    fn the_metadata_table_s_directory_of_another_owner_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("meta");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2750)).unwrap();
        let (me, gid) = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        group_dir(&dir, me, gid, 0o750).unwrap();
        assert!(group_dir(&dir, me.wrapping_add(1), gid, 0o750).is_err());
    }
}
