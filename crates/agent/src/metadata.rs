//! The node's metadata service: what a guest gets at its first boot. The same service is to give
//! workload identity later.
//!
//! - It speaks the OpenStack metadata format, for compatibility only: it is the one open format
//!   that guest agents read from a plain HTTP service without a vendor's own identifiers: cloud-init
//!   (Linux, BSD), cloudbase-init (Windows), Ignition and others. Other clouds that are not
//!   OpenStack do the same. cloud-init uses it only when SMBIOS says so ([`SMBIOS`]).
//! - Guests ask `169.254.169.254:80`. The flows of each
//!   instance port send that traffic to the namespace `tg-meta`, with the port's own source
//!   address in 169.254.192.0/18 instead of the guest's ([`client`]); the reverse flow puts the
//!   guest's back. The server knows the caller by that address only: the port's flows let out
//!   only the guest's own MAC and address, so a guest cannot pass for another, and overlapping
//!   guest addresses never meet.
//! - One process per node, `torngat-meta.service`, user `torngat-meta`, in that namespace and
//!   sandboxed ([`confinement`]). It answers `GET /openstack/{VERSION}/{meta_data.json,user_data,...}`.
//!   User data is served as the tenant gave it; the rest is made by a serializer. Requests that came
//!   through a proxy (`X-Forwarded-For`) are refused.
//! - The agent writes what it serves: a file for each instance with its finished answers
//!   ([`contents`]), never changed under its name ([`Guest`]) by the same agent, and an [`Index`] of
//!   the client addresses. The service keeps the index alone in memory and sends each answer from
//!   the file in pieces: what guests carry does not count for its memory. A file for each instance,
//!   not one for all: a guest that does not read holds a file open after it was replaced, and holds
//!   its own data only.
//! - The namespace only takes TCP to port 80 from client addresses, and sends only replies.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use http_body_util::{Either, Full};
use hyper::body::{Body, Bytes, Frame, SizeHint};
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;
use tonic::transport::Channel;

use crate::net::mac_str;
use torngat_api::compute::Instance;
use torngat_api::guest::MAX_USER_DATA;
use torngat_proto::v1::GuestConfig;
use torngat_proto::v1::control_client::ControlClient;
use uuid::Uuid;

use crate::net::{Host, IP};

pub const META_NS: &str = "tg-meta";
/// The namespace's leg on the bridge (host side), and inside.
pub const META_PORT: &str = "tgmeta";
const META_DEV: &str = "meta0";
pub const META_USER: &str = "torngat-meta";
pub const META_UNIT: &str = "torngat-meta.service";
/// Where guests ask.
pub const ADDRESS: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
/// The service's MAC on the bridge.
pub const META_MAC: [u8; 6] = [0x02, 0x74, 0x6d, 0x65, 0x74, 0x61];
/// The client addresses' next hop in the namespace: only a name for the reverse flows' MAC.
const NEXT_HOP: Ipv4Addr = Ipv4Addr::new(169, 254, 191, 254);
const NEXT_HOP_MAC: [u8; 6] = [0x02, 0x74, 0x6d, 0x65, 0x74, 0x62];
const CLIENTS: &str = "169.254.192.0/18";
/// Client addresses a node has: one per instance port.
pub const MAX_CLIENTS: u16 = 16382;
/// What QEMU puts in the guest's SMBIOS: our own names, and the chassis asset tag that has
/// cloud-init read the OpenStack metadata format (it does not on plain x86 QEMU otherwise). That
/// tag is a compatibility marker only, as on other clouds speaking this format; the product stays
/// ours.
pub const SMBIOS: &[&str] = &[
    "type=1,manufacturer=Torngat,product=Torngat Compute",
    "type=3,manufacturer=Torngat,asset=OpenStack Nova",
];

/// The metadata format versions served (all the same), newest first: guests take the newest
/// they know, or `latest`.
const VERSIONS: &[&str] = &["2018-08-27", "latest"];

/// The source address the service sees for client `i` (0 ≤ i < [`MAX_CLIENTS`]).
pub fn client(i: u16) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(Ipv4Addr::new(169, 254, 192, 0)) + 1 + u32::from(i))
}

/// How long a client number is given to no other port after its port is gone: longer than an answer
/// to that port can be on its way ([`CONNECTION_TIMEOUT`]). It holds within one run of the agent; a
/// new agent ends the service, and every connection with it, before it sets any metadata flows.
pub const REST: Duration = Duration::from_secs(60);

/// Client numbers for `ports`: the one each has, the lowest free for the others, but none of
/// `resting` and none that another port had until now ([`REST`]). A port without one when all are
/// taken is left out.
pub fn clients(
    had: &BTreeMap<String, u16>,
    ports: &[String],
    resting: &BTreeSet<u16>,
) -> BTreeMap<String, u16> {
    let mut out = BTreeMap::new();
    let mut used = BTreeSet::new();
    for p in ports {
        if let Some(&i) = had.get(p)
            && i < MAX_CLIENTS
            && used.insert(i)
        {
            out.insert(p.clone(), i);
        }
    }
    used.extend(had.values());
    let mut free = (0..MAX_CLIENTS).filter(|i| !used.contains(i) && !resting.contains(i));
    for p in ports {
        if !out.contains_key(p)
            && let Some(i) = free.next()
        {
            out.insert(p.clone(), i);
        }
    }
    out
}

fn mac_hex(m: [u8; 6]) -> String {
    format!("0x{}", mac_str(m).replace(':', ""))
}

/// The flows of instance port `port` (the guest's `mac` and `ip`) for the service, as client
/// number `i`: its requests to the service, ARP for the service's address answered on the spot
/// (a guest may see 169.254/16 as on its link), and the service's replies back.
pub fn flows(port: &str, mac: &str, ip: Ipv4Addr, i: u16) -> Vec<String> {
    let c = client(i);
    let own = format!("in_port={port},vlan_tci=0x0000/0x1fff,dl_src={mac}");
    let svc = mac_str(META_MAC);
    vec![
        format!(
            "priority=310,{own},tcp,nw_src={ip},nw_dst={ADDRESS},tp_dst=80,actions=mod_dl_src:{},mod_dl_dst:{svc},mod_nw_src:{c},output:{META_PORT}",
            mac_str(NEXT_HOP_MAC)
        ),
        format!(
            "priority=310,{own},arp,arp_op=1,arp_spa={ip},arp_tpa={ADDRESS},actions=move:NXM_OF_ETH_SRC[]->NXM_OF_ETH_DST[],mod_dl_src:{svc},load:0x2->NXM_OF_ARP_OP[],move:NXM_NX_ARP_SHA[]->NXM_NX_ARP_THA[],move:NXM_OF_ARP_SPA[]->NXM_OF_ARP_TPA[],load:{}->NXM_NX_ARP_SHA[],load:0x{:08x}->NXM_OF_ARP_SPA[],in_port",
            mac_hex(META_MAC),
            u32::from(ADDRESS)
        ),
        format!(
            "priority=310,in_port={META_PORT},tcp,nw_src={ADDRESS},nw_dst={c},tp_src=80,actions=mod_dl_src:{svc},mod_dl_dst:{mac},mod_nw_dst:{ip},output:{port}"
        ),
    ]
}

/// The namespace's rules: TCP to the service from client addresses in, replies out, nothing else
/// (IPv6 neither).
pub fn rules() -> String {
    format!(
        "flush ruleset
table inet tg {{
  chain input {{
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    iifname {META_DEV} ip saddr {CLIENTS} ip daddr {ADDRESS} tcp dport 80 ct state new accept
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
  }}
  chain output {{
    type filter hook output priority 0; policy drop;
    oif lo accept
    ct state established,related accept
  }}
}}
"
    )
}

/// Sets up the namespace: its leg (the bridge port is the caller's), the service's address, the
/// way back to client addresses, its rules.
pub async fn reconcile_ns(host: &impl Host) -> Result<(), String> {
    let have = crate::router::namespaces(host).await?;
    crate::router::ensure_ns(host, &have, META_NS).await?;
    if !host.has_link(META_PORT) {
        host.run(
            IP,
            &[
                "link", "add", META_PORT, "type", "veth", "peer", "name", META_DEV, "netns",
                META_NS,
            ],
            None,
        )
        .await?;
    }
    host.run(IP, &["link", "set", META_PORT, "up"], None)
        .await?;
    let mac = mac_str(META_MAC);
    host.run_in(
        META_NS,
        IP,
        &["link", "set", META_DEV, "address", &mac, "up"],
        None,
    )
    .await?;
    crate::router::no_ipv6(host, META_NS).await;
    // The service listens on port 80 without a capability: in its namespace only.
    host.sysctl_in(
        META_NS,
        &[
            ("ipv4/ip_unprivileged_port_start", "80"),
            ("ipv4/ip_forward", "0"),
        ],
    )
    .await?;
    crate::router::only_addr(host, META_NS, META_DEV, &format!("{ADDRESS}/32")).await?;
    let hop = NEXT_HOP.to_string();
    host.run_in(
        META_NS,
        IP,
        &[
            "neigh",
            "replace",
            &hop,
            "lladdr",
            &mac_str(NEXT_HOP_MAC),
            "dev",
            META_DEV,
            "nud",
            "permanent",
        ],
        None,
    )
    .await?;
    host.run_in(
        META_NS,
        IP,
        &[
            "route", "replace", CLIENTS, "via", &hop, "dev", META_DEV, "onlink",
        ],
        None,
    )
    .await?;
    crate::router::nft(host, META_NS, &rules()).await
}

/// What an instance's guest gets, as of one generation of the instance. It names the file that holds
/// it, beside the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guest {
    pub uid: Uuid,
    pub generation: u64,
}

impl Guest {
    pub fn file(&self) -> String {
        format!("{}.{}", self.uid, self.generation)
    }

    /// Whether `name` is one that [`Guest::file`] gives, or its temporary file's.
    pub fn is_file(name: &str) -> bool {
        name.split_once('.').is_some_and(|(uid, rest)| {
            let uid = uid.parse::<Uuid>().is_ok_and(|u| u.to_string() == uid);
            let generation = rest.parse::<u64>().is_ok_and(|g| g.to_string() == rest);
            uid && (generation || rest == "tmp")
        })
    }
}

/// Which guest is behind each client address: all that the service keeps in memory.
#[derive(Debug, Serialize, Deserialize)]
pub struct Index {
    version: u32,
    ports: BTreeMap<Ipv4Addr, Guest>,
}

impl Index {
    const VERSION: u32 = 1;

    pub fn new(ports: BTreeMap<Ipv4Addr, Guest>) -> Self {
        Self {
            version: Self::VERSION,
            ports,
        }
    }

    fn read(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        let index: Self = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if index.version != Self::VERSION {
            return Err(format!("version {} is not known", index.version));
        }
        // Loopback's are for tests: from elsewhere no packet has one.
        let ours =
            |a: &Ipv4Addr| (client(0)..=client(MAX_CLIENTS - 1)).contains(a) || a.is_loopback();
        if let Some(a) = index.ports.keys().find(|a| !ours(a)) {
            return Err(format!("{a} is not a client address"));
        }
        Ok(index)
    }
}

/// The head of an instance's file: these bytes, its uid, the length of `meta_data.json` and of the
/// user data ([`NONE`] without), both big-endian. The two follow, and nothing else.
const MAGIC: &[u8; 8] = b"TGGUEST1";
const HEAD: usize = 8 + 16 + 4 + 4;
const NONE: u32 = u32::MAX;
/// Largest `meta_data.json`: the most keys, each of the largest size with every character escaped,
/// are half of it.
const MAX_META: usize = 1024 * 1024;

/// The file of instance `uid`: what its guest is answered. An error if it is larger than the service
/// reads.
pub fn contents(uid: Uuid, hostname: &str, config: &GuestConfig) -> Result<Vec<u8>, String> {
    let keys: serde_json::Map<String, serde_json::Value> = config
        .ssh_keys
        .iter()
        .enumerate()
        .map(|(i, k)| (format!("key{i}"), k.clone().into()))
        .collect();
    let meta = serde_json::json!({
        "uuid": uid.to_string(),
        "name": hostname,
        "hostname": hostname,
        "launch_index": 0,
        "public_keys": keys,
    })
    .to_string();
    let user = config.user_data.as_deref();
    let length = |part: &str, most: usize| {
        u32::try_from(part.len())
            .ok()
            .filter(|_| part.len() <= most)
            .ok_or_else(|| format!("{} bytes, over {most}", part.len()))
    };
    let mut out = Vec::with_capacity(HEAD + meta.len() + user.map_or(0, str::len));
    out.extend(MAGIC);
    out.extend(uid.as_bytes());
    out.extend(length(&meta, MAX_META)?.to_be_bytes());
    let user_length = user.map_or(Ok(NONE), |u| length(u, MAX_USER_DATA))?;
    out.extend(user_length.to_be_bytes());
    out.extend(meta.as_bytes());
    out.extend(user.unwrap_or_default().as_bytes());
    Ok(out)
}

/// The generation of each instance here whose file is written. Its SSH keys and user data are
/// fetched from the controller once for each generation, written, and not kept.
#[derive(Debug, Default)]
pub struct Guests(BTreeMap<Uuid, u64>);

impl Guests {
    /// Those of `instances` that are to have a file.
    fn served(instances: &[Instance]) -> impl Iterator<Item = &Instance> {
        let served =
            |i: &&Instance| !i.spec.interfaces.is_empty() && i.metadata.delete_time.is_none();
        instances.iter().filter(served)
    }

    /// Forgets the files that are of no use with `instances`, and gives their names: their instance is
    /// gone, has no interface, or is of a newer generation.
    pub fn forget(&mut self, instances: &[Instance]) -> Vec<String> {
        let wanted: BTreeMap<Uuid, u64> = Self::served(instances)
            .map(|i| (i.metadata.uid, i.metadata.generation))
            .collect();
        let useless =
            |uid: &Uuid, written: &mut u64| wanted.get(uid).is_none_or(|now| *written < *now);
        let old = self.0.extract_if(.., useless);
        old.map(|(uid, generation)| Guest { uid, generation }.file())
            .collect()
    }

    /// Those of `instances` whose file is to be written.
    pub fn lacking<'a>(&self, instances: &'a [Instance]) -> Vec<&'a Instance> {
        Self::served(instances)
            .filter(|i| self.ready(i).is_none())
            .collect()
    }

    /// Has `write` make the file of `inst`, with `config` as fetched from the controller.
    pub fn write(
        &mut self,
        inst: &Instance,
        config: &GuestConfig,
        write: impl FnOnce(&str, &[u8]) -> std::io::Result<()>,
    ) {
        let uid = inst.metadata.uid;
        // Under the generation it was read at, which may be newer than the list's.
        let guest = Guest {
            uid,
            generation: config.generation,
        };
        let written = contents(uid, inst.metadata.name.as_str(), config)
            .and_then(|c| write(&guest.file(), &c).map_err(|e| e.to_string()));
        match written {
            Ok(()) => {
                self.0.insert(uid, guest.generation);
            }
            Err(e) => {
                tracing::warn!(instance = %uid, error = %e,
                    "cannot write what the metadata service gives the guest: it gets nothing");
                self.0.remove(&uid);
            }
        }
    }

    /// What the guest of `inst` gets, once its file is written: never one of an older generation,
    /// which can hold a key that was removed since.
    pub fn ready(&self, inst: &Instance) -> Option<Guest> {
        let uid = inst.metadata.uid;
        let generation = *self.0.get(&uid)?;
        (generation >= inst.metadata.generation).then_some(Guest { uid, generation })
    }

    /// The names of the files written.
    pub fn files(&self) -> BTreeSet<String> {
        let file = |(&uid, &generation)| Guest { uid, generation }.file();
        self.0.iter().map(file).collect()
    }
}

/// What the guest of `inst` gets at its first boot, from the controller. `None` when it cannot be
/// fetched now: tried again on the next pass.
pub async fn fetch(client: &mut ControlClient<Channel>, inst: &Instance) -> Option<GuestConfig> {
    let torngat_api::Scope::Project { org, project } = &inst.metadata.scope else {
        return None;
    };
    let req = torngat_proto::v1::GuestConfigRequest {
        org: org.to_string(),
        project: project.to_string(),
        name: inst.metadata.name.to_string(),
        uid: inst.metadata.uid.to_string(),
    };
    match client.get_guest_config(req).await {
        Ok(r) => Some(r.into_inner()),
        Err(e) => {
            tracing::warn!(instance = %inst.metadata.uid, error = %e.message(),
                "cannot get the guest's SSH keys and user data");
            None
        }
    }
}

/// The metadata process's sandbox: the VM units' one, in the metadata namespace, IPv4 only and
/// only link-local addresses.
pub fn confinement() -> Vec<String> {
    let mut p = crate::qemu::sandbox();
    p.extend([
        format!("NetworkNamespacePath=/run/netns/{META_NS}"),
        "IPAddressAllow=169.254.0.0/16".into(),
        "IPAddressDeny=any".into(),
        "RestrictAddressFamilies=AF_INET".into(),
        "RestrictSUIDSGID=yes".into(),
        "PrivateDevices=yes".into(),
        "DevicePolicy=closed".into(),
        "LimitCORE=0".into(),
        "UMask=0077".into(),
        "CPUQuota=50%".into(),
        "MemoryMax=128M".into(),
        "TasksMax=32".into(),
        "SystemCallFilter=@system-service".into(),
        "SystemCallErrorNumber=EPERM".into(),
    ]);
    p
}

/// Connections served at once, from one guest at once, and how long one may take. One counts until the
/// kernel holds nothing of it any more ([`serve_on`]).
const MAX_CONNECTIONS: usize = 256;
const MAX_PER_CLIENT: usize = 8;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections that the kernel completed and [`serve`] has not taken yet, as `TcpListener::bind` has.
const BACKLOG: u32 = 128;
/// What the program holds of a connection's request, and of its answer, at most at once.
const BUFFER: usize = 16 * 1024;

/// What the service answers from: the index at `path`, the instances' files beside it.
struct Served {
    path: PathBuf,
    last: Mutex<LastIndex>,
}

/// The index as last read (`None`: it could not be), and the file's inode and modification time then
/// (each write is a new file, renamed over the old one).
#[derive(Default)]
struct LastIndex {
    modified: Option<(u64, SystemTime)>,
    index: Option<Arc<Index>>,
}

impl Served {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_owned(),
            last: Mutex::default(),
        }
    }

    /// The index as it is now. One that cannot be read, or is of a version not known, takes the last
    /// good one's place: by that one, a client number given again since would get another's data.
    fn index(&self) -> Option<Arc<Index>> {
        use std::os::unix::fs::MetadataExt;
        let modified = std::fs::metadata(&self.path)
            .and_then(|m| Ok((m.ino(), m.modified()?)))
            .ok();
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if modified.is_none() || last.modified != modified {
            let read = Index::read(&self.path)
                .inspect_err(|e| tracing::warn!(error = %e, "unreadable metadata index"));
            let index = read.ok().map(Arc::new);
            *last = LastIndex { modified, index };
        }
        last.index.clone()
    }

    /// The file of the guest at client address `peer`. `None` when there is none after some tries: it
    /// is being replaced (an index names only files that are there, until the next one is), or
    /// something is wrong with it.
    async fn guest(&self, peer: Ipv4Addr) -> Option<GuestFile> {
        for wait in [0, 10, 50, 200] {
            tokio::time::sleep(Duration::from_millis(wait)).await;
            let Some(guest) = self.index().and_then(|i| i.ports.get(&peer).copied()) else {
                continue;
            };
            match GuestFile::open(&self.path.with_file_name(guest.file()), guest.uid) {
                Ok(f) => return Some(f),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(instance = %guest.uid, error = %e, "unusable metadata file");
                    return None;
                }
            }
        }
        None
    }
}

/// An instance's file, open, its head checked.
struct GuestFile {
    file: std::fs::File,
    meta: u64,
    user: Option<u64>,
}

impl GuestFile {
    /// Opens the file at `path`, which must say itself that it is of the instance `uid`: no guest is
    /// ever sent another's.
    fn open(path: &Path, uid: Uuid) -> std::io::Result<Self> {
        use std::os::unix::fs::{FileExt, OpenOptionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(path)?;
        let m = file.metadata()?;
        let mut head = [0; HEAD];
        file.read_exact_at(&mut head, 0)?;
        let number = |at: usize| {
            head[at..at + 4]
                .iter()
                .fold(0, |n, b| n << 8 | u32::from(*b))
        };
        let (meta, user) = (u64::from(number(24)), number(28));
        let user = (user != NONE).then_some(u64::from(user));
        let right = m.is_file()
            && head[..8] == *MAGIC
            && head[8..24] == *uid.as_bytes()
            && meta <= MAX_META as u64
            && user.is_none_or(|u| u <= MAX_USER_DATA as u64)
            && m.len() == HEAD as u64 + meta + user.unwrap_or(0);
        right
            .then_some(Self { file, meta, user })
            .ok_or_else(|| std::io::Error::other("its head is not as it should be"))
    }

    fn meta_data(self) -> Pieces {
        let at = HEAD as u64;
        let end = at + self.meta;
        let file = self.file;
        Pieces { file, at, end }
    }

    fn user_data(self) -> Option<Pieces> {
        let at = HEAD as u64 + self.meta;
        let end = at + self.user?;
        let file = self.file;
        Some(Pieces { file, at, end })
    }
}

/// The bytes `at..end` of a file, read as they are sent. The file is memory (`/run`): reading it
/// waits for nothing.
struct Pieces {
    file: std::fs::File,
    at: u64,
    end: u64,
}

impl Body for Pieces {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        use std::os::unix::fs::FileExt;
        let mut piece = vec![0; BUFFER.min(usize::try_from(self.end - self.at).unwrap_or(BUFFER))];
        if piece.is_empty() {
            return Poll::Ready(None);
        }
        let read = self.file.read_exact_at(&mut piece, self.at);
        self.at += piece.len() as u64;
        Poll::Ready(Some(read.map(|()| Frame::data(piece.into()))))
    }

    fn is_end_stream(&self) -> bool {
        self.at >= self.end
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.end - self.at)
    }
}

type Answer = Response<Either<Full<Bytes>, Pieces>>;

fn typed(status: StatusCode, kind: &'static str, body: Either<Full<Bytes>, Pieces>) -> Answer {
    let mut r = Response::new(body);
    *r.status_mut() = status;
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(kind),
    );
    r
}

const TEXT: &str = "text/plain; charset=utf-8";
const JSON: &str = "application/json";

fn text(status: StatusCode, body: impl Into<Bytes>) -> Answer {
    typed(status, TEXT, Either::Left(Full::new(body.into())))
}

/// The answer to `req` from client address `peer`.
async fn answer<B>(served: &Served, peer: Ipv4Addr, req: &Request<B>) -> Answer {
    if req.method() != Method::GET {
        return text(StatusCode::METHOD_NOT_ALLOWED, "");
    }
    // Through a proxy in the guest (or a request it was made to send): not the guest's own.
    if req.headers().contains_key("x-forwarded-for") {
        return text(StatusCode::FORBIDDEN, "");
    }
    let path = req.uri().path();
    if path == "/openstack" || path == "/openstack/" {
        return text(StatusCode::OK, VERSIONS.join("\n"));
    }
    let file = path
        .strip_prefix("/openstack/")
        .and_then(|p| p.split_once('/'))
        .filter(|(version, _)| VERSIONS.contains(version));
    let Some((_, file)) = file else {
        return text(StatusCode::NOT_FOUND, "");
    };
    let (user, kind) = match file {
        "meta_data.json" => (false, JSON),
        "user_data" => (true, TEXT),
        "vendor_data.json" | "vendor_data2.json" => {
            return typed(StatusCode::OK, JSON, Either::Left(Full::new("{}".into())));
        }
        _ => return text(StatusCode::NOT_FOUND, ""),
    };
    // Not "not found": a guest takes that for "you have none", and never asks again.
    let Some(guest) = served.guest(peer).await else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "");
    };
    let body = if user {
        guest.user_data()
    } else {
        Some(guest.meta_data())
    };
    match body {
        Some(b) => typed(StatusCode::OK, kind, Either::Right(b)),
        // As cloud-init and cloudbase-init expect.
        None => text(StatusCode::NOT_FOUND, ""),
    }
}

/// Connections open per client address.
type Open = Arc<Mutex<BTreeMap<Ipv4Addr, usize>>>;

/// One open connection of a client, counted until dropped.
struct Counted(Open, Ipv4Addr);

impl Counted {
    /// None if the client has its share open already.
    fn new(open: &Open, peer: Ipv4Addr) -> Option<Self> {
        let mut o = open.lock().unwrap_or_else(PoisonError::into_inner);
        let n = o.entry(peer).or_default();
        if *n >= MAX_PER_CLIENT {
            return None;
        }
        *n += 1;
        Some(Self(open.clone(), peer))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut o = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = o.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                o.remove(&self.1);
            }
        }
    }
}

/// The kernel's buffers of one connection, in bytes, which it doubles for its own part. They count for
/// the unit's memory limit, and left to the kernel they grow to megabytes for a guest that asks for
/// its user data again and again and does not read it.
const SENT: u32 = 16 * 1024;
const RECEIVED: u32 = 16 * 1024;

/// Listens on `addr`, with what its connections have from it:
/// - fixed buffers: set before it listens, as the window that a connection offers is sized when it is
///   made;
/// - one that is not finished when it is closed, by the end of this program too, is reset and the
///   kernel keeps nothing of it. Closed as usual, what the guest has not taken or acknowledged would
///   stay there for as long as the guest likes, and count for no one.
fn listener(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    socket.set_send_buffer_size(SENT)?;
    socket.set_recv_buffer_size(RECEIVED)?;
    socket.set_zero_linger()?;
    socket.bind(addr)?;
    socket.listen(BACKLOG)
}

/// Serves the index at `index`, and the files beside it, on `listen` until it cannot listen.
pub async fn serve(listen: SocketAddr, index: &Path) -> std::io::Result<()> {
    serve_on(listener(listen)?, index, CONNECTION_TIMEOUT).await;
    Ok(())
}

/// [`serve`], each connection for at most `limit`.
async fn serve_on(listener: tokio::net::TcpListener, index: &Path, limit: Duration) {
    let served = Arc::new(Served::new(index));
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let open = Open::default();
    loop {
        let (mut connection, peer) = match listener.accept().await {
            Ok(a) => a,
            // Out of descriptors, a connection reset before it was taken: go on.
            Err(e) => {
                tracing::warn!(error = %e, "cannot accept a connection");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let std::net::IpAddr::V4(peer) = peer.ip() else {
            continue;
        };
        // Busy, or this guest has its share: it asks again. One guest cannot hold them all.
        let Some(counted) = Counted::new(&open, peer) else {
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let served = served.clone();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                let served = served.clone();
                async move { Ok::<_, std::convert::Infallible>(answer(&served, peer, &req).await) }
            });
            let _ = tokio::time::timeout(limit, async {
                let stream = &mut connection;
                let conn = hyper::server::conn::http1::Builder::new()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(5))
                    .max_buf_size(BUFFER)
                    // One answer, so that no guest holds a place without asking.
                    .keep_alive(false)
                    // A guest may close its side as soon as it has asked.
                    .half_close(true)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service);
                let _ = conn.await;
                taken(&mut connection).await;
            })
            .await;
            drop(connection);
            drop((slot, counted));
        });
    }
}

/// Ends the answer on `stream` and waits until the guest has it and has closed its side.
async fn taken(stream: &mut tokio::net::TcpStream) {
    let _ = stream.shutdown().await;
    let _ = tokio::io::copy(stream, &mut tokio::io::sink()).await;
    // A guest may close its side before it has read: the kernel knows no peer once all is done,
    // most often one round trip from here.
    let mut wait = Duration::from_millis(1);
    while stream.peer_addr().is_ok() {
        tokio::time::sleep(wait).await;
        wait = (2 * wait).min(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use rustix::net::sockopt;

    #[test]
    fn connections_per_client() {
        let open = Open::default();
        let (a, b) = (client(0), client(1));
        let held: Vec<_> = (0..MAX_PER_CLIENT)
            .map(|_| Counted::new(&open, a).unwrap())
            .collect();
        assert!(Counted::new(&open, a).is_none());
        assert!(Counted::new(&open, b).is_some());
        drop(held);
        assert!(Counted::new(&open, a).is_some());
        assert!(open.lock().unwrap().is_empty());
    }

    #[test]
    fn client_addresses() {
        assert_eq!(client(0), Ipv4Addr::new(169, 254, 192, 1));
        assert_eq!(client(MAX_CLIENTS - 1), Ipv4Addr::new(169, 254, 255, 254));
        // Apart from the service, the next hop and the transit links (169.254.0.0/18).
        for i in [0, 1000, MAX_CLIENTS - 1] {
            let c = client(i);
            assert!(c != ADDRESS && c != NEXT_HOP && c.octets()[2] >= 192);
        }
        let had = BTreeMap::from([
            ("a".to_owned(), 3),
            ("b".to_owned(), 3),
            ("x".to_owned(), 0),
        ]);
        let got = clients(
            &had,
            &["a".into(), "b".into(), "c".into()],
            &BTreeSet::from([2]),
        );
        assert_eq!(got["a"], 3);
        // Not 0, which x had until now, nor 2, which rests.
        assert_eq!(got["b"], 1);
        assert_eq!(got["c"], 4);
        assert!(REST > CONNECTION_TIMEOUT);
    }

    fn config(generation: u64, keys: &[&str], user_data: Option<&str>) -> GuestConfig {
        GuestConfig {
            ssh_keys: keys.iter().map(|k| (*k).to_owned()).collect(),
            user_data: user_data.map(str::to_owned),
            generation,
        }
    }

    /// Writes the file of `guest` in `dir`, atomically as the agent does.
    fn put(dir: &Path, guest: Guest, config: &GuestConfig) {
        let c = contents(guest.uid, "vm-1", config).unwrap();
        std::fs::write(dir.join("new"), c).unwrap();
        std::fs::rename(dir.join("new"), dir.join(guest.file())).unwrap();
    }

    fn put_index(dir: &Path, bytes: &[u8]) {
        std::fs::write(dir.join("new"), bytes).unwrap();
        std::fs::rename(dir.join("new"), dir.join("table.json")).unwrap();
    }

    fn index(ports: &[(Ipv4Addr, Guest)]) -> Vec<u8> {
        serde_json::to_vec(&Index::new(ports.iter().copied().collect())).unwrap()
    }

    fn guest(uid: u128, generation: u64) -> Guest {
        let uid = Uuid::from_u128(uid);
        Guest { uid, generation }
    }

    fn get(path: &str) -> Request<()> {
        Request::get(path).body(()).unwrap()
    }

    async fn body(r: Answer) -> String {
        use http_body_util::BodyExt;
        let b = r.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(b.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn answers() {
        let peer = client(4);
        let dir = tempfile::tempdir().unwrap();
        let served = Served::new(&dir.path().join("table.json"));
        let g = guest(0, 1);
        put(
            dir.path(),
            g,
            &config(1, &["ssh-ed25519 AAAA x: y #z"], Some("#cloud-config\n")),
        );
        put_index(dir.path(), &index(&[(peer, g)]));
        assert_eq!(
            body(answer(&served, peer, &get("/openstack/")).await).await,
            "2018-08-27\nlatest"
        );
        for v in ["latest", "2018-08-27"] {
            let r = answer(
                &served,
                peer,
                &get(&format!("/openstack/{v}/meta_data.json")),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.headers()["content-type"], "application/json");
            let m: serde_json::Value = serde_json::from_str(&body(r).await).unwrap();
            assert_eq!(m["uuid"], Uuid::nil().to_string());
            assert_eq!(m["hostname"], "vm-1");
            assert_eq!(m["public_keys"]["key0"], "ssh-ed25519 AAAA x: y #z");
        }
        assert_eq!(
            body(answer(&served, peer, &get("/openstack/latest/user_data")).await).await,
            "#cloud-config\n"
        );
        assert_eq!(
            body(answer(&served, peer, &get("/openstack/latest/vendor_data2.json")).await).await,
            "{}"
        );
        // Another version or path, a proxied request, another method: nothing.
        for path in [
            "/openstack/2012-08-10/meta_data.json",
            "/openstack/latest/../latest/meta_data.json",
            "/latest/meta-data",
        ] {
            assert_eq!(
                answer(&served, peer, &get(path)).await.status(),
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
        // Another address: nothing, and not "you have none".
        let other = answer(&served, client(5), &get("/openstack/latest/meta_data.json")).await;
        assert_eq!(other.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body(other).await, "");
        let mut proxied = get("/openstack/latest/user_data");
        proxied
            .headers_mut()
            .insert("x-forwarded-for", "10.0.0.1".parse().unwrap());
        assert_eq!(
            answer(&served, peer, &proxied).await.status(),
            StatusCode::FORBIDDEN
        );
        let put_request = Request::put("/openstack/latest/user_data")
            .body(())
            .unwrap();
        assert_eq!(
            answer(&served, peer, &put_request).await.status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        // No user data: not found.
        put(dir.path(), g, &config(1, &[], None));
        assert_eq!(
            answer(&served, peer, &get("/openstack/latest/user_data"))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    /// An index that cannot be read takes the last good one's place, which would answer a client
    /// number given again since with another's data. The table of an agent from before is one.
    #[tokio::test]
    async fn an_index_that_is_not_known_ends_the_answers() {
        let peer = client(4);
        let dir = tempfile::tempdir().unwrap();
        let served = Served::new(&dir.path().join("table.json"));
        let g = guest(7, 1);
        put(dir.path(), g, &config(1, &[], Some("mine")));
        let status = async || {
            answer(&served, peer, &get("/openstack/latest/user_data"))
                .await
                .status()
        };
        assert_eq!(status().await, StatusCode::SERVICE_UNAVAILABLE, "none yet");
        let good = index(&[(peer, g)]);
        let text = String::from_utf8(good.clone()).unwrap();
        for bad in [
            text.replace("\"version\":1", "\"version\":2"),
            text.replace("169.254.192.5", "10.0.0.5"),
            text[..text.len() / 2].to_owned(),
            format!(
                r#"{{"{peer}":{{"instance_id":"{}","hostname":"a","public_keys":[],"user_data":"x"}}}}"#,
                g.uid
            ),
        ] {
            assert_ne!(bad, text);
            put_index(dir.path(), &good);
            assert_eq!(status().await, StatusCode::OK);
            put_index(dir.path(), bad.as_bytes());
            assert_eq!(status().await, StatusCode::SERVICE_UNAVAILABLE, "{bad}");
        }
        put_index(dir.path(), &good);
        assert_eq!(status().await, StatusCode::OK);
        std::fs::remove_file(dir.path().join("table.json")).unwrap();
        assert_eq!(status().await, StatusCode::SERVICE_UNAVAILABLE, "gone");
    }

    /// Whatever is wrong with an instance's file, or whosever it is: not a byte of it is sent.
    #[tokio::test]
    async fn a_file_that_is_not_this_guest_s_is_not_sent() {
        let peer = client(4);
        let dir = tempfile::tempdir().unwrap();
        let served = Served::new(&dir.path().join("table.json"));
        let (mine, other) = (guest(7, 1), guest(8, 1));
        put_index(dir.path(), &index(&[(peer, mine)]));
        let good = contents(mine.uid, "vm-1", &config(1, &[], Some("mine"))).unwrap();
        let theirs = contents(other.uid, "vm-2", &config(1, &[], Some("theirs"))).unwrap();
        let with = |at: usize, b: u8| {
            let mut c = good.clone();
            c[at] = b;
            c
        };
        let path = dir.path().join(mine.file());
        let ask = async || {
            let mut said = Vec::new();
            for file in ["user_data", "meta_data.json"] {
                let r = answer(&served, peer, &get(&format!("/openstack/latest/{file}"))).await;
                said.push((r.status(), body(r).await));
            }
            said
        };
        std::fs::write(&path, &good).unwrap();
        assert_eq!(ask().await[0], (StatusCode::OK, "mine".to_owned()));
        let refused = (StatusCode::SERVICE_UNAVAILABLE, String::new());
        for (what, bad) in [
            ("another's", theirs.clone()),
            ("of another version", with(7, b'2')),
            ("a longer first part", with(27, good[27] + 1)),
            ("a longer second part", with(31, good[31] + 1)),
            ("a huge second part", with(28, 0x7f)),
            ("cut", good[..good.len() - 1].to_vec()),
            ("cut in its head", good[..HEAD - 1].to_vec()),
            ("empty", vec![]),
            ("with more after it", [&good[..], b"x"].concat()),
        ] {
            std::fs::write(&path, bad).unwrap();
            assert_eq!(ask().await, [refused.clone(), refused.clone()], "{what}");
        }
        std::fs::remove_file(&path).unwrap();
        std::fs::write(dir.path().join("real"), &good).unwrap();
        std::os::unix::fs::symlink("real", &path).unwrap();
        assert_eq!(ask().await[0], refused, "a link");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(ask().await[0], refused, "gone");
    }

    /// The index read just before the agent replaced it can name a file that is gone: it is read again.
    #[tokio::test]
    async fn a_file_replaced_between_the_index_and_its_opening_is_found() {
        let peer = client(4);
        let dir = tempfile::tempdir().unwrap();
        let served = Served::new(&dir.path().join("table.json"));
        let (old, new) = (guest(7, 1), guest(7, 2));
        put_index(dir.path(), &index(&[(peer, old)]));
        put(dir.path(), new, &config(2, &[], Some("new")));
        let later = async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            put_index(dir.path(), &index(&[(peer, new)]));
        };
        let request = get("/openstack/latest/user_data");
        let (r, ()) = tokio::join!(answer(&served, peer, &request), later);
        assert_eq!(body(r).await, "new");
    }

    /// An answer that began before its file was replaced and removed goes on with that file.
    #[tokio::test]
    async fn an_answer_is_of_one_generation() {
        use tokio::io::AsyncReadExt;
        let (addr, dir) = served("x".repeat(64 * 1024), Duration::from_secs(60)).await;
        let mut c = asked(addr).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (old, new) = (guest(7, 1), guest(7, 2));
        put(
            dir.path(),
            new,
            &config(2, &[], Some(&"y".repeat(64 * 1024))),
        );
        put_index(dir.path(), &index(&[(Ipv4Addr::LOCALHOST, new)]));
        std::fs::remove_file(dir.path().join(old.file())).unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert!(got.ends_with(&[b'x'; 64 * 1024]), "{}", got.len());
        let mut c = asked(addr).await;
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert!(got.ends_with(&[b'y'; 64 * 1024]), "{}", got.len());
    }

    #[test]
    fn the_names_of_the_instances_files() {
        let g = guest(7, 12);
        assert_eq!(g.file(), "00000000-0000-0000-0000-000000000007.12");
        assert!(Guest::is_file(&g.file()));
        assert!(Guest::is_file("00000000-0000-0000-0000-000000000007.tmp"));
        for not in [
            "table.json",
            "table.tmp",
            "00000000-0000-0000-0000-000000000007",
            "00000000-0000-0000-0000-000000000007.",
            "00000000-0000-0000-0000-000000000007.012",
            "00000000-0000-0000-0000-000000000007.+1",
            "00000000-0000-0000-0000-000000000007.1.2",
            "00000000000000000000000000000007.1",
            "7.1",
        ] {
            assert!(!Guest::is_file(not), "{not}");
        }
    }

    /// What the agent writes, the service reads: at the most that an instance can have too.
    #[test]
    fn the_largest_guest_is_served() {
        let dir = tempfile::tempdir().unwrap();
        let (key, data) = (
            // Escaped, each of its characters is two.
            "\"".repeat(8192),
            "x".repeat(MAX_USER_DATA),
        );
        let keys = [key.as_str(); torngat_api::guest::MAX_SSH_KEYS];
        let g = guest(7, 1);
        put(dir.path(), g, &config(1, &keys, Some(&data)));
        let f = GuestFile::open(&dir.path().join(g.file()), g.uid).unwrap();
        assert_eq!(f.user, Some(MAX_USER_DATA as u64));
        // Over it: an error for the agent, not a file that the service refuses.
        contents(g.uid, "a", &config(1, &[], Some(&format!("{data}x")))).unwrap_err();
    }

    /// The service on loopback with `user_data` for its clients, each connection for at most `limit`.
    async fn served(user_data: String, limit: Duration) -> (SocketAddr, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let g = guest(7, 1);
        put(dir.path(), g, &config(1, &[], Some(&user_data)));
        put_index(dir.path(), &index(&[(Ipv4Addr::LOCALHOST, g)]));
        let l = listener((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let addr = l.local_addr().unwrap();
        let path = dir.path().join("table.json");
        tokio::spawn(async move { serve_on(l, &path, limit).await });
        (addr, dir)
    }

    /// A client that asked for its user data and has read nothing yet; its own buffer is the
    /// smallest there is, so that the answer stays with the service.
    async fn asked(addr: SocketAddr) -> tokio::net::TcpStream {
        let s = tokio::net::TcpSocket::new_v4().unwrap();
        s.set_recv_buffer_size(1).unwrap();
        let mut s = s.connect(addr).await.unwrap();
        s.write_all(b"GET /openstack/latest/user_data HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        s
    }

    /// Left to the kernel they grow to megabytes, and 256 of them past the unit's memory limit.
    #[tokio::test]
    async fn a_connection_s_kernel_buffers_are_fixed() {
        let l = listener((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let _client = asked(l.local_addr().unwrap()).await;
        let (s, _) = l.accept().await.unwrap();
        let sizes = (
            sockopt::socket_send_buffer_size(&s).unwrap(),
            sockopt::socket_recv_buffer_size(&s).unwrap(),
        );
        assert_eq!(sockopt::socket_linger(&s).unwrap(), Some(Duration::ZERO));
        // The kernel doubles what it is given.
        assert_eq!(sizes, (2 * SENT as usize, 2 * RECEIVED as usize));
        // All of them, the program's own part too: a piece of the answer, what hyper reads into and one
        // more piece of the kernel's.
        let one = sizes.0 + sizes.1 + BUFFER + BUFFER + 64 * 1024;
        assert!(confinement().contains(&"MemoryMax=128M".to_owned()));
        assert!(MAX_CONNECTIONS * one <= 40 << 20, "{one}");
    }

    /// Closed as usual, the kernel would go on holding it, counted by nobody.
    #[tokio::test]
    async fn what_a_guest_has_not_read_in_time_is_thrown_away() {
        use tokio::io::AsyncReadExt;
        let (addr, _dir) = served("x".repeat(64 * 1024), Duration::from_millis(300)).await;
        let mut c = asked(addr).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let mut got = Vec::new();
        let e = c.read_to_end(&mut got).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(got.len() < 32 * 1024, "{}", got.len());
    }

    /// Also of a guest that closes its own side first: it still gets the answer.
    #[tokio::test]
    async fn a_connection_counts_until_the_guest_has_its_answer() {
        use tokio::io::AsyncReadExt;
        // It fits in the kernel's buffer: the service is done with it at once.
        let (addr, _dir) = served("x".repeat(12 * 1024), Duration::from_secs(60)).await;
        let mut held = Vec::new();
        for _ in 0..MAX_PER_CLIENT {
            held.push(asked(addr).await);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        for c in &mut held {
            c.shutdown().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        // One more is refused, with a reset: closed as usual it would stay in the kernel for as long
        // as the guest does not acknowledge it, counted by nobody.
        let mut got = Vec::new();
        let mut more = tokio::net::TcpStream::connect(addr).await.unwrap();
        let refused = more.read_to_end(&mut got).await.unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionReset);
        for mut c in held {
            let mut got = Vec::new();
            c.read_to_end(&mut got).await.unwrap();
            assert!(got.ends_with(&[b'x'; 12 * 1024]), "{}", got.len());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut c = asked(addr).await;
        c.read_to_end(&mut got).await.unwrap();
        assert!(got.ends_with(&[b'x'; 12 * 1024]));
    }

    /// Its own side closed right after it asked: the answer is larger than the kernel takes at once.
    #[tokio::test]
    async fn a_guest_that_closes_its_side_gets_the_whole_answer() {
        use tokio::io::AsyncReadExt;
        let (addr, _dir) = served("x".repeat(64 * 1024), Duration::from_secs(60)).await;
        let mut c = asked(addr).await;
        c.shutdown().await.unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.unwrap();
        assert!(got.ends_with(&[b'x'; 64 * 1024]), "{}", got.len());
    }

    /// One that asked nothing and closed, and one that has its answer and does not ask again: neither
    /// holds a place until the limit.
    #[tokio::test]
    async fn an_idle_connection_holds_no_place() {
        use tokio::io::AsyncReadExt;
        let (addr, _dir) = served("x".into(), Duration::from_secs(60)).await;
        for asks in [false, true] {
            for _ in 0..2 * MAX_PER_CLIENT {
                let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
                if asks {
                    c.write_all(b"GET /openstack/latest/user_data HTTP/1.1\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    c.shutdown().await.unwrap();
                }
                // It ends by itself, at once: not after the time to ask in.
                let mut got = Vec::new();
                tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut got))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(got.ends_with(b"x"), asks);
                drop(c);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    #[test]
    fn flows_rewrite_both_ways() {
        let f = flows("tgi01", "02:00:00:00:00:01", Ipv4Addr::new(10, 0, 0, 2), 7);
        assert!(f[0].contains("nw_src=10.0.0.2,nw_dst=169.254.169.254"));
        assert!(f[0].contains("mod_nw_src:169.254.192.8,output:tgmeta"));
        assert!(f[1].contains("arp_tpa=169.254.169.254") && f[1].ends_with("in_port"));
        assert!(f[2].contains("in_port=tgmeta,tcp,nw_src=169.254.169.254,nw_dst=169.254.192.8"));
        assert!(f[2].contains("mod_nw_dst:10.0.0.2,output:tgi01"));
    }
}
