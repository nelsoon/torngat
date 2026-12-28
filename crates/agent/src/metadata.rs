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
//!   sandboxed ([`confinement`]). It reads the table the agent writes ([`Table`]: an entry per
//!   client address) and answers `GET /openstack/{VERSION}/{meta_data.json,user_data,...}`. User
//!   data is served as the tenant gave it; the rest is made by a serializer. Requests that came
//!   through a proxy (`X-Forwarded-For`) are refused.
//! - The namespace only takes TCP to port 80 from client addresses, and sends only replies.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;
use tonic::transport::Channel;

use crate::net::mac_str;
use torngat_api::compute::Instance;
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

/// Client numbers for `ports`: the one each has, the lowest free for the others. A port without
/// one when all are taken is left out.
pub fn clients(had: &BTreeMap<String, u16>, ports: &[String]) -> BTreeMap<String, u16> {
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
    let mut free = (0..MAX_CLIENTS).filter(|i| !used.contains(i));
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

/// What one instance's guest gets.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub instance_id: Uuid,
    pub hostname: String,
    #[serde(default)]
    pub public_keys: Vec<String>,
    #[serde(default)]
    pub user_data: Option<String>,
}

impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("instance_id", &self.instance_id)
            .field("hostname", &self.hostname)
            .field("public_keys", &self.public_keys.len())
            .field("user_data", &self.user_data.as_ref().map(String::len))
            .finish()
    }
}

/// What the service answers, by client address.
pub type Table = BTreeMap<Ipv4Addr, Entry>;

/// The SSH keys and user data of the node's instances, fetched from the controller once per
/// generation of each instance.
#[derive(Default)]
pub struct Guests(BTreeMap<Uuid, (u64, GuestConfig)>);

impl std::fmt::Debug for Guests {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Guests({} instances)", self.0.len())
    }
}

impl Guests {
    /// Fetches what instances with interfaces lack (or have from an older generation), forgets the
    /// others. One that cannot be fetched now is tried again on the next pass.
    pub async fn refresh(&mut self, client: &mut ControlClient<Channel>, instances: &[Instance]) {
        let wanted: BTreeSet<Uuid> = instances
            .iter()
            .filter(|i| !i.spec.interfaces.is_empty() && i.metadata.delete_time.is_none())
            .map(|i| i.metadata.uid)
            .collect();
        self.0.retain(|u, _| wanted.contains(u));
        for i in instances
            .iter()
            .filter(|i| wanted.contains(&i.metadata.uid))
        {
            let generation = i.metadata.generation;
            if self
                .0
                .get(&i.metadata.uid)
                .is_some_and(|(g, _)| *g >= generation)
            {
                continue;
            }
            let torngat_api::Scope::Project { org, project } = &i.metadata.scope else {
                continue;
            };
            let req = torngat_proto::v1::GuestConfigRequest {
                org: org.to_string(),
                project: project.to_string(),
                name: i.metadata.name.to_string(),
                uid: i.metadata.uid.to_string(),
            };
            match client.get_guest_config(req).await {
                // Under the generation it was read at, which may be newer than the list's.
                Ok(r) => {
                    let r = r.into_inner();
                    self.0.insert(i.metadata.uid, (r.generation, r));
                }
                Err(e) => {
                    tracing::warn!(instance = %i.metadata.uid, error = %e.message(),
                        "cannot get the guest's SSH keys and user data");
                }
            }
        }
    }

    /// Sets what the guest of `inst` gets, as fetched from the controller.
    pub fn insert(&mut self, inst: &Instance, config: GuestConfig) {
        self.0
            .insert(inst.metadata.uid, (inst.metadata.generation, config));
    }

    /// What the guest of `inst` gets, once it is known.
    pub fn entry(&self, inst: &Instance) -> Option<Entry> {
        let (_, g) = self.0.get(&inst.metadata.uid)?;
        Some(Entry {
            instance_id: inst.metadata.uid,
            hostname: inst.metadata.name.to_string(),
            public_keys: g.ssh_keys.clone(),
            user_data: g.user_data.clone(),
        })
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

/// The table as last read, and the file's inode and modification time then (each write is a new
/// file, renamed over the old one).
type Loaded = Arc<Mutex<(Option<(u64, SystemTime)>, Arc<Table>)>>;

fn load(path: &Path, loaded: &Loaded) -> Arc<Table> {
    use std::os::unix::fs::MetadataExt;
    let modified = std::fs::metadata(path)
        .and_then(|m| Ok((m.ino(), m.modified()?)))
        .ok();
    let mut l = loaded.lock().unwrap_or_else(PoisonError::into_inner);
    if modified.is_some() && l.0 != modified {
        match std::fs::read(path).map(|b| serde_json::from_slice::<Table>(&b)) {
            Ok(Ok(t)) => *l = (modified, Arc::new(t)),
            Ok(Err(e)) => tracing::warn!(error = %e, "unreadable metadata table"),
            Err(e) => tracing::warn!(error = %e, "cannot read the metadata table"),
        }
    }
    l.1.clone()
}

fn text(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = status;
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

fn json(v: serde_json::Value) -> Response<Full<Bytes>> {
    let mut r = text(StatusCode::OK, v.to_string());
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    r
}

/// The answer to `req` from client address `peer`.
pub fn answer<B>(table: &Table, peer: Ipv4Addr, req: &Request<B>) -> Response<Full<Bytes>> {
    if req.method() != Method::GET {
        return text(StatusCode::METHOD_NOT_ALLOWED, "");
    }
    // Through a proxy in the guest (or a request it was made to send): not the guest's own.
    if req.headers().contains_key("x-forwarded-for") {
        return text(StatusCode::FORBIDDEN, "");
    }
    let Some(e) = table.get(&peer) else {
        return text(StatusCode::NOT_FOUND, "");
    };
    let path = req.uri().path();
    if path == "/openstack" || path == "/openstack/" {
        return text(StatusCode::OK, VERSIONS.join("\n"));
    }
    let Some((version, file)) = path
        .strip_prefix("/openstack/")
        .and_then(|p| p.split_once('/'))
    else {
        return text(StatusCode::NOT_FOUND, "");
    };
    if !VERSIONS.contains(&version) {
        return text(StatusCode::NOT_FOUND, "");
    }
    match file {
        "meta_data.json" => {
            let keys: serde_json::Map<String, serde_json::Value> = e
                .public_keys
                .iter()
                .enumerate()
                .map(|(i, k)| (format!("key{i}"), k.clone().into()))
                .collect();
            let m = serde_json::json!({
                "uuid": e.instance_id.to_string(),
                "name": e.hostname,
                "hostname": e.hostname,
                "launch_index": 0,
                "public_keys": keys,
            });
            json(m)
        }
        // None: not found, as cloud-init and cloudbase-init expect.
        "user_data" => match &e.user_data {
            Some(u) => text(StatusCode::OK, u.clone()),
            None => text(StatusCode::NOT_FOUND, ""),
        },
        "vendor_data.json" | "vendor_data2.json" => json(serde_json::json!({})),
        _ => text(StatusCode::NOT_FOUND, ""),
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

/// Serves the table at `table` on `listen` until it cannot listen.
pub async fn serve(listen: SocketAddr, table: &Path) -> std::io::Result<()> {
    serve_on(listener(listen)?, table, CONNECTION_TIMEOUT).await;
    Ok(())
}

/// [`serve`], each connection for at most `limit`.
async fn serve_on(listener: tokio::net::TcpListener, table: &Path, limit: Duration) {
    let loaded: Loaded = Arc::default();
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let open = Open::default();
    let path = Arc::new(table.to_owned());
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
        let (loaded, path) = (loaded.clone(), path.clone());
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                let table = load(&path, &loaded);
                async move { Ok::<_, std::convert::Infallible>(answer(&table, peer, &req)) }
            });
            let _ = tokio::time::timeout(limit, async {
                let stream = &mut connection;
                let conn = hyper::server::conn::http1::Builder::new()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(5))
                    .max_buf_size(16 * 1024)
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
        let got = clients(&had, &["a".into(), "b".into(), "c".into()]);
        assert_eq!(got["a"], 3);
        assert_eq!(got["b"], 0);
        assert_eq!(got["c"], 1);
    }

    #[test]
    fn answers() {
        let peer = client(4);
        let table = Table::from([(
            peer,
            Entry {
                instance_id: Uuid::nil(),
                hostname: "vm-1".into(),
                public_keys: vec!["ssh-ed25519 AAAA x: y #z".into()],
                user_data: Some("#cloud-config\n".into()),
            },
        )]);
        let get = |path: &str| Request::get(path).body(()).unwrap();
        let body = |r: Response<Full<Bytes>>| {
            use http_body_util::BodyExt;
            let b = futures_executor(r.into_body().collect());
            String::from_utf8(b.unwrap().to_bytes().to_vec()).unwrap()
        };
        assert_eq!(
            body(answer(&table, peer, &get("/openstack/"))),
            "2018-08-27\nlatest"
        );
        for v in ["latest", "2018-08-27"] {
            let r = answer(
                &table,
                peer,
                &get(&format!("/openstack/{v}/meta_data.json")),
            );
            assert_eq!(r.status(), StatusCode::OK);
            let m: serde_json::Value = serde_json::from_str(&body(r)).unwrap();
            assert_eq!(m["uuid"], Uuid::nil().to_string());
            assert_eq!(m["hostname"], "vm-1");
            assert_eq!(m["public_keys"]["key0"], "ssh-ed25519 AAAA x: y #z");
        }
        assert_eq!(
            body(answer(&table, peer, &get("/openstack/latest/user_data"))),
            "#cloud-config\n"
        );
        assert_eq!(
            body(answer(
                &table,
                peer,
                &get("/openstack/latest/vendor_data2.json")
            )),
            "{}"
        );
        // No user data: not found.
        let mut none = table.clone();
        none.get_mut(&peer).unwrap().user_data = None;
        assert_eq!(
            answer(&none, peer, &get("/openstack/latest/user_data")).status(),
            StatusCode::NOT_FOUND
        );
        // Another address, version or path, a proxied request, another method: nothing.
        for (who, path) in [
            (client(5), "/openstack/latest/meta_data.json"),
            (peer, "/openstack/2012-08-10/meta_data.json"),
            (peer, "/openstack/latest/../latest/meta_data.json"),
            (peer, "/latest/meta-data"),
        ] {
            assert_eq!(
                answer(&table, who, &get(path)).status(),
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
        let mut proxied = get("/openstack/latest/user_data");
        proxied
            .headers_mut()
            .insert("x-forwarded-for", "10.0.0.1".parse().unwrap());
        assert_eq!(
            answer(&table, peer, &proxied).status(),
            StatusCode::FORBIDDEN
        );
        let put = Request::put("/openstack/latest/user_data")
            .body(())
            .unwrap();
        assert_eq!(
            answer(&table, peer, &put).status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    /// The service on loopback with `user_data` for its clients, each connection for at most `limit`.
    async fn served(user_data: String, limit: Duration) -> (SocketAddr, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("table");
        let table = Table::from([(
            Ipv4Addr::LOCALHOST,
            Entry {
                instance_id: Uuid::nil(),
                hostname: "vm-1".into(),
                public_keys: vec![],
                user_data: Some(user_data),
            },
        )]);
        std::fs::write(&path, serde_json::to_vec(&table).unwrap()).unwrap();
        let l = listener((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let addr = l.local_addr().unwrap();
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
        // All of them, the program's own part too: the answer (an instance's keys came in one request
        // of at most 256 KiB), what hyper reads into and one more piece of the kernel's. The table
        // comes on top.
        let one = sizes.0 + sizes.1 + 256 * 1024 + 16 * 1024 + 64 * 1024;
        assert!(confinement().contains(&"MemoryMax=128M".to_owned()));
        assert!(MAX_CONNECTIONS * one <= 100 << 20, "{one}");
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

    fn futures_executor<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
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
