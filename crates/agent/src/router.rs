//! Routers of private networks, and the node's egress.
//!
//! Each private network on the node gets a router: a network namespace with a leg on the bridge
//! (the network's first address, its guests' gateway) and a transit link to the node's egress
//! namespace. The router SNATs its network to its transit address, so that two networks with the
//! same range never meet. The egress namespace has a leg on the egress provider network, with the
//! address the controller gave the node, and SNATs everything to it. It refuses to forward to
//! the host's own addresses and networks (platform, storage), to link-local addresses (other
//! routers) and to loopback.
//!
//! Transit links use 169.254/16, which networks cannot have: a /30 per router, from its tag.

use std::net::Ipv4Addr;

use torngat_api::network::Cidr;
use uuid::Uuid;

use crate::net::Host;

const IP: &str = "/usr/sbin/ip";
const NFT: &str = "/usr/sbin/nft";
pub const EGRESS_NS: &str = "tg-egress";
/// The egress namespace's leg on the bridge (host side).
pub const EGRESS_PORT: &str = "tgegress";
/// Inside the namespaces.
const LAN: &str = "lan0";
const UP: &str = "up0";
const EXT: &str = "ext0";
const ROUTER_NS_PREFIX: &str = "tgr-";

fn hex(net: Uuid) -> String {
    let b = net.as_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[11], b[12], b[13], b[14], b[15]
    )
}

/// The router namespace of a network.
pub fn router_ns(net: Uuid) -> String {
    format!("{ROUTER_NS_PREFIX}{}", hex(net))
}

/// The router's leg on the bridge (host side).
pub fn router_port(net: Uuid) -> String {
    format!("tgr{}", hex(net))
}

/// The egress side of the router's transit link (in the egress namespace).
fn transit_port(net: Uuid) -> String {
    format!("tgt{}", hex(net))
}

/// The transit /30 of the router whose network has `tag`: (egress side, router side).
pub fn transit(tag: u16) -> (Ipv4Addr, Ipv4Addr) {
    let base = u32::from(Ipv4Addr::new(169, 254, 0, 0)) + u32::from(tag) * 4;
    (Ipv4Addr::from(base + 1), Ipv4Addr::from(base + 2))
}

/// A router's rules: its network out to the transit link, SNATed; replies back; nothing in.
pub fn router_rules() -> String {
    format!(
        "flush ruleset
table inet tg {{
  chain input {{
    type filter hook input priority 0; policy drop;
    meta nfproto ipv6 drop
    ct state established,related accept
    iifname \"{LAN}\" icmp type echo-request accept
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
    meta nfproto ipv6 drop
    ct state established,related accept
    iifname \"{LAN}\" oifname \"{UP}\" accept
  }}
  chain postrouting {{
    type nat hook postrouting priority 100;
    oifname \"{UP}\" masquerade
  }}
}}
"
    )
}

/// The egress namespace's rules: routers out by the provider network, SNATed, never to
/// `blocked` except DNS to `dns` (name servers, which may be in a blocked network); replies back;
/// nothing in. The gateway is a next hop, never a destination.
pub fn egress_rules(blocked: &[Cidr], dns: &[Ipv4Addr]) -> String {
    let elements = |list: Vec<String>| {
        if list.is_empty() {
            String::new()
        } else {
            format!("    elements = {{ {} }}\n", list.join(", "))
        }
    };
    let blocked_e = elements(blocked.iter().map(ToString::to_string).collect());
    let dns_e = elements(dns.iter().map(ToString::to_string).collect());
    format!(
        "flush ruleset
table inet tg {{
  set blocked {{
    type ipv4_addr; flags interval;
{blocked_e}  }}
  set dns {{
    type ipv4_addr;
{dns_e}  }}
  chain input {{
    type filter hook input priority 0; policy drop;
    meta nfproto ipv6 drop
    ct state established,related accept
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
    meta nfproto ipv6 drop
    ct state established,related accept
    iifname \"tgt*\" oifname \"{EXT}\" ip daddr @dns udp dport 53 accept
    iifname \"tgt*\" oifname \"{EXT}\" ip daddr @dns tcp dport 53 accept
    ip daddr @blocked drop
    iifname \"tgt*\" oifname \"{EXT}\" accept
  }}
  chain postrouting {{
    type nat hook postrouting priority 100;
    oifname \"{EXT}\" masquerade
  }}
}}
"
    )
}

/// What tenants must never reach through the egress: the host's own networks and addresses
/// (from `ip -j -4 addr` in the host's namespace), loopback and link-local; a host network that
/// overlaps the egress network too (the other nodes may be on it): there [`egress_rules`] lets
/// only DNS to the name servers through. Networks the host reaches only through a router are
/// that router's to protect.
pub fn blocked(host_addrs_json: &str) -> Result<Vec<Cidr>, String> {
    let v: serde_json::Value = serde_json::from_str(host_addrs_json).map_err(|e| e.to_string())?;
    let mut out = vec![
        Cidr::parse("127.0.0.0/8").map_err(|e| e.to_string())?,
        Cidr::parse("169.254.0.0/16").map_err(|e| e.to_string())?,
    ];
    for link in v.as_array().ok_or("not a list")? {
        for a in link["addr_info"].as_array().into_iter().flatten() {
            let (Some(local), Some(prefix)) = (a["local"].as_str(), a["prefixlen"].as_u64()) else {
                continue;
            };
            let Ok(ip) = local.parse::<Ipv4Addr>() else {
                continue;
            };
            let prefix = u8::try_from(prefix).map_err(|e| e.to_string())?.min(32);
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            let net = Cidr::parse(&format!(
                "{}/{prefix}",
                Ipv4Addr::from(u32::from(ip) & mask)
            ))
            .map_err(|e| e.to_string())?;
            out.push(net);
            out.push(Cidr::parse(&format!("{ip}/32")).map_err(|e| e.to_string())?);
        }
    }
    out.sort_by_key(|c| (u32::from(c.addr), c.prefix));
    out.dedup();
    // nftables refuses overlapping intervals in a set. Sorted by address then prefix, one that
    // overlaps an earlier one is inside it.
    let mut kept: Vec<Cidr> = Vec::new();
    for c in out {
        if !kept.iter().any(|k| k.overlaps(&c)) {
            kept.push(c);
        }
    }
    Ok(kept)
}

/// The namespaces there are.
pub(crate) async fn namespaces(host: &impl Host) -> Result<Vec<String>, String> {
    let out = host.run(IP, &["-j", "netns", "list"], None).await?;
    if out.trim().is_empty() {
        return Ok(vec![]);
    }
    let v: serde_json::Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    Ok(v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["name"].as_str().map(str::to_owned))
        .collect())
}

pub(crate) async fn ensure_ns(host: &impl Host, have: &[String], ns: &str) -> Result<(), String> {
    if !have.iter().any(|n| n == ns) {
        host.run(IP, &["netns", "add", ns], None).await?;
    }
    host.run_in(ns, IP, &["link", "set", "lo", "up"], None)
        .await?;
    Ok(())
}

/// Whether `link` exists in namespace `ns`.
async fn has_link_in(host: &impl Host, ns: &str, link: &str) -> bool {
    host.run_in(ns, IP, &["link", "show", link], None)
        .await
        .is_ok()
}

/// Loads `rules` in namespace `ns` (entered by the agent, not through `ip netns exec`).
pub(crate) async fn nft(host: &impl Host, ns: &str, rules: &str) -> Result<(), String> {
    host.run_in(ns, NFT, &["-f", "-"], Some(rules.as_bytes()))
        .await
        .map(|_| ())
}

/// IPv6 off in namespace `ns`, `all` and `default` each tried on its own. Best effort: a host
/// without IPv6 has no such keys, and the nft rules drop IPv6 whatever these say (defence in
/// depth). A key the host does not have is no failure (logged at debug); any other error, a
/// refusal by the agent's AppArmor profile or a namespace that is missing included, is logged as
/// a warning (the key and the error). The callers go on; the errors are returned for the tests.
pub(crate) async fn no_ipv6(host: &impl Host, ns: &str) -> Vec<String> {
    // The host's error for a missing file: the namespace, the file, then the system's error.
    let not_found =
        std::io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error()).to_string();
    let mut failed = Vec::new();
    for key in [
        "ipv6/conf/all/disable_ipv6",
        "ipv6/conf/default/disable_ipv6",
    ] {
        match host.sysctl_in(ns, &[(key, "1")]).await {
            Ok(()) => {}
            // No such key, the key's own file and nothing else: a host without IPv6, nothing to
            // turn off. (A namespace that is missing names its own file.)
            Err(error) if error == format!("in {ns}: /proc/sys/net/{key}: {not_found}") => {
                tracing::debug!(namespace = ns, key, %error, "no IPv6 to turn off");
            }
            Err(error) => {
                tracing::warn!(namespace = ns, key, %error, "IPv6 not turned off");
                failed.push(error);
            }
        }
    }
    failed
}

/// IPv4 forwarding on, IPv6 off.
async fn forwarding(host: &impl Host, ns: &str) -> Result<(), String> {
    no_ipv6(host, ns).await;
    host.sysctl_in(ns, &[("ipv4/ip_forward", "1")]).await
}

/// A private network's router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Router {
    pub network: Uuid,
    pub cidr: Cidr,
    pub tag: u16,
}

/// The node's egress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Egress {
    pub ip: Ipv4Addr,
    pub cidr: Cidr,
    pub gateway: Ipv4Addr,
    /// Name servers private networks are told of: reachable (DNS only) even in a blocked network.
    pub dns: Vec<Ipv4Addr>,
    pub mtu: u32,
}

/// The egress leg's MAC, from its address (unique on the provider network): fixed, so that the
/// bridge can refuse it from outside.
pub fn egress_mac(ip: Ipv4Addr) -> [u8; 6] {
    let o = ip.octets();
    [0x02, 0x74, o[0], o[1], o[2], o[3]]
}

/// Sets `addr` on `dev` in `ns`, and removes any other IPv4 address there (left from a tag or an
/// address that changed).
pub(crate) async fn only_addr(
    host: &impl Host,
    ns: &str,
    dev: &str,
    addr: &str,
) -> Result<(), String> {
    // The others first: one in the same subnet would make the new one a secondary, gone with it.
    let shown = host
        .run_in(ns, IP, &["-j", "-4", "addr", "show", "dev", dev], None)
        .await?;
    let v: serde_json::Value = serde_json::from_str(&shown).map_err(|e| e.to_string())?;
    for a in v[0]["addr_info"].as_array().into_iter().flatten() {
        if let (Some(l), Some(p)) = (a["local"].as_str(), a["prefixlen"].as_u64()) {
            let have = format!("{l}/{p}");
            if have != addr {
                host.run_in(ns, IP, &["addr", "del", &have, "dev", dev], None)
                    .await?;
            }
        }
    }
    host.run_in(ns, IP, &["addr", "replace", addr, "dev", dev], None)
        .await
        .map(|_| ())
}

/// Brings the router and egress namespaces in line: `routers` and `egress` exist and are set,
/// others are removed.
pub async fn reconcile(
    host: &impl Host,
    routers: &[Router],
    egress: Option<&Egress>,
) -> Result<(), String> {
    let mut have = namespaces(host).await?;
    // Gone first: a router that goes frees its tag's transit link.
    let gone: Vec<String> = have
        .iter()
        .filter(|ns| {
            (ns.starts_with(ROUTER_NS_PREFIX)
                && !routers.iter().any(|r| router_ns(r.network) == **ns))
                || (*ns == EGRESS_NS && egress.is_none())
        })
        .cloned()
        .collect();
    for ns in &gone {
        host.run(IP, &["netns", "del", ns], None).await?;
    }
    have.retain(|n| !gone.contains(n));
    // Routers without an egress have nowhere to go: they still route their network (and its
    // guests reach their gateway), and are linked up once there is one.
    if let Some(e) = egress {
        ensure_ns(host, &have, EGRESS_NS).await?;
        have.push(EGRESS_NS.into());
        if !host.has_link(EGRESS_PORT) {
            host.run(
                IP,
                &[
                    "link",
                    "add",
                    EGRESS_PORT,
                    "type",
                    "veth",
                    "peer",
                    "name",
                    EXT,
                    "netns",
                    EGRESS_NS,
                ],
                None,
            )
            .await?;
        }
        let mtu = e.mtu.to_string();
        host.run(IP, &["link", "set", EGRESS_PORT, "mtu", &mtu, "up"], None)
            .await?;
        let addr = format!("{}/{}", e.ip, e.cidr.prefix);
        let mac = crate::net::mac_str(egress_mac(e.ip));
        let gw = e.gateway.to_string();
        host.run_in(EGRESS_NS, IP, &["link", "set", EXT, "address", &mac], None)
            .await?;
        host.run_in(
            EGRESS_NS,
            IP,
            &["link", "set", EXT, "mtu", &mtu, "up"],
            None,
        )
        .await?;
        only_addr(host, EGRESS_NS, EXT, &addr).await?;
        host.run_in(
            EGRESS_NS,
            IP,
            &["route", "replace", "default", "via", &gw, "dev", EXT],
            None,
        )
        .await?;
        forwarding(host, EGRESS_NS).await?;
        let host_addrs = host.run(IP, &["-j", "-4", "addr", "show"], None).await?;
        let mut dns = e.dns.clone();
        dns.sort_unstable();
        dns.dedup();
        nft(host, EGRESS_NS, &egress_rules(&blocked(&host_addrs)?, &dns)).await?;
    }
    for r in routers {
        let ns = router_ns(r.network);
        ensure_ns(host, &have, &ns).await?;
        let leg = router_port(r.network);
        if !host.has_link(&leg) {
            host.run(
                IP,
                &[
                    "link", "add", &leg, "type", "veth", "peer", "name", LAN, "netns", &ns,
                ],
                None,
            )
            .await?;
        }
        host.run(IP, &["link", "set", &leg, "up"], None).await?;
        let (first, _) = r.cidr.hosts();
        let lan = format!("{first}/{}", r.cidr.prefix);
        host.run_in(&ns, IP, &["link", "set", LAN, "up"], None)
            .await?;
        only_addr(host, &ns, LAN, &lan).await?;
        forwarding(host, &ns).await?;
        nft(host, &ns, &router_rules()).await?;
        if egress.is_none() {
            continue;
        }
        let t = transit_port(r.network);
        if !has_link_in(host, EGRESS_NS, &t).await {
            host.run_in(
                EGRESS_NS,
                IP,
                &[
                    "link", "add", &t, "type", "veth", "peer", "name", UP, "netns", &ns,
                ],
                None,
            )
            .await?;
        }
        let (outer, inner) = transit(r.tag);
        let outer_a = format!("{outer}/30");
        let inner_a = format!("{inner}/30");
        host.run_in(EGRESS_NS, IP, &["link", "set", &t, "up"], None)
            .await?;
        host.run_in(&ns, IP, &["link", "set", UP, "up"], None)
            .await?;
        only_addr(host, EGRESS_NS, &t, &outer_a).await?;
        only_addr(host, &ns, UP, &inner_a).await?;
        let via = outer.to_string();
        host.run_in(
            &ns,
            IP,
            &["route", "replace", "default", "via", &via, "dev", UP],
            None,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn names_and_transit() {
        let u: Uuid = "0190a1b2-c3d4-7e5f-8a6b-1c2d3e4f5a6b".parse().unwrap();
        assert_eq!(router_ns(u), "tgr-2d3e4f5a6b");
        assert_eq!(router_port(u), "tgr2d3e4f5a6b");
        assert!(transit_port(u).len() <= 15);
        assert_eq!(
            transit(1),
            (Ipv4Addr::new(169, 254, 0, 5), Ipv4Addr::new(169, 254, 0, 6))
        );
        assert_eq!(
            transit(4094),
            (
                Ipv4Addr::new(169, 254, 63, 249),
                Ipv4Addr::new(169, 254, 63, 250)
            )
        );
    }

    #[test]
    fn blocked_addresses() {
        let json = r#"[
          {"ifname":"lo","addr_info":[{"local":"127.0.0.1","prefixlen":8}]},
          {"ifname":"eth0","addr_info":[{"local":"10.20.30.5","prefixlen":24}]},
          {"ifname":"eth1","addr_info":[{"local":"203.0.113.5","prefixlen":24}]}
        ]"#;
        let b: Vec<String> = blocked(json)
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        // The host's networks, even the one the egress is on: there only the gateway and name
        // servers are let through.
        assert_eq!(
            b,
            [
                "10.20.30.0/24",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "203.0.113.0/24"
            ]
        );
        let ns = Ipv4Addr::new(203, 0, 113, 53);
        let rules = egress_rules(&blocked(json).unwrap(), &[ns]);
        assert!(
            rules.contains(
                "elements = { 10.20.30.0/24, 127.0.0.0/8, 169.254.0.0/16, 203.0.113.0/24 }"
            )
        );
        assert!(rules.contains("elements = { 203.0.113.53 }"));
        assert!(rules.contains("ip daddr @dns udp dport 53 accept"));
        assert!(rules.contains("ip daddr @blocked drop"));
        assert!(rules.contains("meta nfproto ipv6 drop"));
        assert!(router_rules().contains("oifname \"up0\" masquerade"));
        assert_eq!(egress_mac(ns), [2, 0x74, 203, 0, 113, 53]);
    }

    /// A host that runs nothing and records what it is asked to run.
    #[derive(Default)]
    struct Recorder {
        runs: std::sync::Mutex<Vec<(String, Vec<String>)>>,
        /// Run in a namespace: the namespace, the program and its arguments.
        runs_in: std::sync::Mutex<Vec<(String, String, Vec<String>)>>,
        /// Written in a namespace: the namespace, the sysctl, the value.
        sysctls: std::sync::Mutex<Vec<(String, String, String)>>,
        /// A sysctl the host does not have: tried, recorded, and an error (`ENOENT`).
        missing: Option<&'static str>,
        /// A sysctl that cannot be written: tried, recorded, and an error (`EROFS`).
        read_only: Option<&'static str>,
        /// A sysctl the access policy refuses: tried, recorded, and an error (`EACCES`).
        refused: Option<&'static str>,
        /// No such namespace: every sysctl fails before its file is opened (the namespace's file
        /// is missing, `ENOENT`).
        no_namespace: bool,
    }

    /// The error the real host gives for writing `key`: the file, then the system's error.
    fn sysctl_error(key: &str, errno: rustix::io::Errno) -> String {
        let e = std::io::Error::from_raw_os_error(errno.raw_os_error());
        format!("in tg-egress: /proc/sys/net/{key}: {e}")
    }

    fn owned(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_owned()).collect()
    }

    /// What the recorder answers: no link exists (`ip link show` fails), and `ip -j` finds
    /// nothing.
    fn answer(args: &[&str]) -> Result<String, String> {
        if args.windows(2).any(|w| w == ["link", "show"]) {
            return Err("no such device".into());
        }
        Ok("[]".into())
    }

    /// Whether `arg` is iproute2's `-netns` option, in any of the spellings `ip` takes.
    fn is_netns_option(arg: &str) -> bool {
        let name = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'));
        name.is_some_and(|n| !n.is_empty() && "netns".starts_with(n))
    }

    impl Host for Recorder {
        async fn run(&self, prog: &str, args: &[&str], _: Option<&[u8]>) -> Result<String, String> {
            self.runs
                .lock()
                .unwrap()
                .push((prog.to_owned(), owned(args)));
            answer(args)
        }
        async fn run_in(
            &self,
            ns: &str,
            prog: &str,
            args: &[&str],
            _: Option<&[u8]>,
        ) -> Result<String, String> {
            self.runs_in
                .lock()
                .unwrap()
                .push((ns.to_owned(), prog.to_owned(), owned(args)));
            answer(args)
        }
        async fn sysctl_in(&self, ns: &str, settings: &[(&str, &str)]) -> Result<(), String> {
            // As the real one: in order, up to the first that fails.
            for (k, v) in settings {
                self.sysctls.lock().unwrap().push((
                    ns.to_owned(),
                    (*k).to_owned(),
                    (*v).to_owned(),
                ));
                if self.no_namespace {
                    let e =
                        std::io::Error::from_raw_os_error(rustix::io::Errno::NOENT.raw_os_error());
                    return Err(format!("in {ns}: /run/netns/{ns}: {e}"));
                }
                if self.missing == Some(*k) {
                    return Err(sysctl_error(k, rustix::io::Errno::NOENT));
                }
                if self.read_only == Some(*k) {
                    return Err(sysctl_error(k, rustix::io::Errno::ROFS));
                }
                if self.refused == Some(*k) {
                    return Err(sysctl_error(k, rustix::io::Errno::ACCESS));
                }
            }
            Ok(())
        }
        fn has_link(&self, _: &str) -> bool {
            false
        }
        fn write_leases(&self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn leases_path(&self) -> &std::path::Path {
            std::path::Path::new("/nonexistent")
        }
        fn write_metadata(&self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn write_guest(&self, _: &str, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn metadata_path(&self) -> &std::path::Path {
            std::path::Path::new("/nonexistent")
        }
    }

    fn a_router_and_an_egress() -> (Router, Egress) {
        let router = Router {
            network: "0190a1b2-c3d4-7e5f-8a6b-1c2d3e4f5a6b".parse().unwrap(),
            cidr: Cidr::parse("10.9.0.0/24").unwrap(),
            tag: 7,
        };
        let egress = Egress {
            ip: Ipv4Addr::new(203, 0, 113, 5),
            cidr: Cidr::parse("203.0.113.0/24").unwrap(),
            gateway: Ipv4Addr::new(203, 0, 113, 1),
            dns: vec![Ipv4Addr::new(203, 0, 113, 53)],
            mtu: 1500,
        };
        (router, egress)
    }

    /// Q72 a: `nft` and the sysctls of a router, the egress and the metadata namespace are not run
    /// through `ip netns exec` (it unshares a mount namespace and mounts a new, writable sysfs),
    /// and no `sysctl` or `nft` is run in the agent's own namespace.
    #[tokio::test]
    async fn nothing_runs_through_ip_netns_exec() {
        let host = Recorder::default();
        let (router, egress) = a_router_and_an_egress();
        reconcile(&host, &[router], Some(&egress)).await.unwrap();
        crate::metadata::reconcile_ns(&host).await.unwrap();
        let runs = host.runs.lock().unwrap().clone();
        assert!(!runs.is_empty());
        for (prog, args) in &runs {
            assert!(
                !args.windows(2).any(|w| w[0] == "netns" && w[1] == "exec"),
                "{prog} {args:?}"
            );
            assert!(
                !args.iter().any(|a| a == "nft" || a == "sysctl"),
                "{prog} {args:?}"
            );
            assert!(
                !prog.ends_with("/nft") && !prog.ends_with("/sysctl"),
                "{prog} {args:?}"
            );
            // Q157 a: `ip -n` switches namespace as `ip netns exec` does (iproute2's
            // `netns_switch`: a mount namespace and a new sysfs).
            assert!(!args.iter().any(|a| is_netns_option(a)), "{prog} {args:?}");
        }
    }

    #[test]
    fn netns_option_spellings() {
        for yes in ["-n", "-ne", "-net", "-netn", "-netns", "--n", "--netns"] {
            assert!(is_netns_option(yes), "{yes}");
        }
        for no in ["-", "--", "-4", "-j", "-netnsx", "netns", "-f", "n"] {
            assert!(!is_netns_option(no), "{no}");
        }
    }

    /// Q157 a: every `ip` command in a router's, the egress's or the metadata namespace runs in
    /// it, entered by the agent, with no `-n`; these are all the commands run in a namespace.
    #[tokio::test]
    async fn ip_runs_in_its_namespace() {
        let host = Recorder::default();
        let (router, egress) = a_router_and_an_egress();
        let r = router_ns(router.network);
        reconcile(&host, &[router], Some(&egress)).await.unwrap();
        crate::metadata::reconcile_ns(&host).await.unwrap();
        let (eg, meta) = (EGRESS_NS, crate::metadata::META_NS);
        let ip = |ns: &str, args: &[&str]| (ns.to_owned(), IP.to_owned(), owned(args));
        let nft = |ns: &str| (ns.to_owned(), NFT.to_owned(), owned(&["-f", "-"]));
        let want = [
            ip(eg, &["link", "set", "lo", "up"]),
            ip(eg, &["link", "set", "ext0", "address", "02:74:cb:00:71:05"]),
            ip(eg, &["link", "set", "ext0", "mtu", "1500", "up"]),
            ip(eg, &["-j", "-4", "addr", "show", "dev", "ext0"]),
            ip(eg, &["addr", "replace", "203.0.113.5/24", "dev", "ext0"]),
            ip(
                eg,
                &[
                    "route",
                    "replace",
                    "default",
                    "via",
                    "203.0.113.1",
                    "dev",
                    "ext0",
                ],
            ),
            nft(eg),
            ip(&r, &["link", "set", "lo", "up"]),
            ip(&r, &["link", "set", "lan0", "up"]),
            ip(&r, &["-j", "-4", "addr", "show", "dev", "lan0"]),
            ip(&r, &["addr", "replace", "10.9.0.1/24", "dev", "lan0"]),
            nft(&r),
            ip(eg, &["link", "show", "tgt2d3e4f5a6b"]),
            ip(
                eg,
                &[
                    "link",
                    "add",
                    "tgt2d3e4f5a6b",
                    "type",
                    "veth",
                    "peer",
                    "name",
                    "up0",
                    "netns",
                    &r,
                ],
            ),
            ip(eg, &["link", "set", "tgt2d3e4f5a6b", "up"]),
            ip(&r, &["link", "set", "up0", "up"]),
            ip(eg, &["-j", "-4", "addr", "show", "dev", "tgt2d3e4f5a6b"]),
            ip(
                eg,
                &["addr", "replace", "169.254.0.29/30", "dev", "tgt2d3e4f5a6b"],
            ),
            ip(&r, &["-j", "-4", "addr", "show", "dev", "up0"]),
            ip(&r, &["addr", "replace", "169.254.0.30/30", "dev", "up0"]),
            ip(
                &r,
                &[
                    "route",
                    "replace",
                    "default",
                    "via",
                    "169.254.0.29",
                    "dev",
                    "up0",
                ],
            ),
            ip(meta, &["link", "set", "lo", "up"]),
            ip(
                meta,
                &["link", "set", "meta0", "address", "02:74:6d:65:74:61", "up"],
            ),
            ip(meta, &["-j", "-4", "addr", "show", "dev", "meta0"]),
            ip(
                meta,
                &["addr", "replace", "169.254.169.254/32", "dev", "meta0"],
            ),
            ip(
                meta,
                &[
                    "neigh",
                    "replace",
                    "169.254.191.254",
                    "lladdr",
                    "02:74:6d:65:74:62",
                    "dev",
                    "meta0",
                    "nud",
                    "permanent",
                ],
            ),
            ip(
                meta,
                &[
                    "route",
                    "replace",
                    "169.254.192.0/18",
                    "via",
                    "169.254.191.254",
                    "dev",
                    "meta0",
                    "onlink",
                ],
            ),
            nft(meta),
        ];
        assert_eq!(*host.runs_in.lock().unwrap(), want);
    }

    /// Q160 a: IPv6 off tries `all` and `default` each on its own, and what failed is reported
    /// (and logged), not dropped.
    #[tokio::test]
    async fn ipv6_off_tries_each_key_and_reports_what_failed() {
        let host = Recorder {
            missing: Some("ipv6/conf/all/disable_ipv6"),
            read_only: Some("ipv6/conf/default/disable_ipv6"),
            ..Recorder::default()
        };
        let failed = no_ipv6(&host, EGRESS_NS).await;
        let tried: Vec<String> = host
            .sysctls
            .lock()
            .unwrap()
            .iter()
            .map(|(_, k, _)| k.clone())
            .collect();
        assert_eq!(
            tried,
            [
                "ipv6/conf/all/disable_ipv6",
                "ipv6/conf/default/disable_ipv6"
            ]
        );
        // A key the host does not have (no IPv6) is not a failure; any other error is.
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(
            failed[0].contains("ipv6/conf/default/disable_ipv6")
                && failed[0].contains("Read-only file system"),
            "{failed:?}"
        );
        // Nothing failed, nothing reported.
        assert!(no_ipv6(&Recorder::default(), EGRESS_NS).await.is_empty());
    }

    /// Only a missing key is "no IPv6" (#144 step 1, S1-9b, the follow-up of #390's review): a key
    /// the access policy refuses (the agent's AppArmor profile) and a namespace that is missing
    /// (its file, not the key's, not found) are failures, reported.
    #[tokio::test]
    async fn ipv6_off_takes_only_a_missing_key_for_no_ipv6() {
        let refused = Recorder {
            refused: Some("ipv6/conf/all/disable_ipv6"),
            ..Recorder::default()
        };
        let failed = no_ipv6(&refused, EGRESS_NS).await;
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert!(failed[0].contains("Permission denied"), "{failed:?}");
        let gone = Recorder {
            no_namespace: true,
            ..Recorder::default()
        };
        let failed = no_ipv6(&gone, EGRESS_NS).await;
        assert_eq!(failed.len(), 2, "{failed:?}");
        assert!(
            failed.iter().all(|e| e.contains("/run/netns/tg-egress")),
            "{failed:?}"
        );
    }

    /// Q72 a: `nft` runs in each namespace that gets rules, entered by the agent, as itself (no
    /// runner in front of it); the sysctls are written in their namespace.
    #[tokio::test]
    async fn nft_and_sysctls_go_to_their_namespace() {
        let host = Recorder::default();
        let (router, egress) = a_router_and_an_egress();
        let rns = router_ns(router.network);
        reconcile(&host, &[router], Some(&egress)).await.unwrap();
        crate::metadata::reconcile_ns(&host).await.unwrap();
        let nft = |ns: &str| {
            (
                ns.to_owned(),
                "/usr/sbin/nft".to_owned(),
                owned(&["-f", "-"]),
            )
        };
        let nfts: Vec<_> = host
            .runs_in
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, prog, _)| prog.as_str() != IP)
            .cloned()
            .collect();
        assert_eq!(
            nfts,
            [nft(EGRESS_NS), nft(&rns), nft(crate::metadata::META_NS)]
        );
        let set = |ns: &str, k: &str, v: &str| (ns.to_owned(), k.to_owned(), v.to_owned());
        let mut want = Vec::new();
        for ns in [EGRESS_NS, &rns] {
            want.extend([
                set(ns, "ipv6/conf/all/disable_ipv6", "1"),
                set(ns, "ipv6/conf/default/disable_ipv6", "1"),
                set(ns, "ipv4/ip_forward", "1"),
            ]);
        }
        let meta = crate::metadata::META_NS;
        want.extend([
            set(meta, "ipv6/conf/all/disable_ipv6", "1"),
            set(meta, "ipv6/conf/default/disable_ipv6", "1"),
            set(meta, "ipv4/ip_unprivileged_port_start", "80"),
            set(meta, "ipv4/ip_forward", "0"),
        ]);
        assert_eq!(*host.sysctls.lock().unwrap(), want);
    }
}
