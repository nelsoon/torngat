//! Routers of private networks, and the node's egress (DESIGN §29.19).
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
    ct state established,related accept
    iifname \"{LAN}\" icmp type echo-request accept
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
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
/// `blocked`; replies back; nothing in.
pub fn egress_rules(blocked: &[Cidr]) -> String {
    let elements = if blocked.is_empty() {
        String::new()
    } else {
        let list: Vec<String> = blocked.iter().map(|c| c.to_string()).collect();
        format!("    elements = {{ {} }}\n", list.join(", "))
    };
    format!(
        "flush ruleset
table inet tg {{
  set blocked {{
    type ipv4_addr; flags interval;
{elements}  }}
  chain input {{
    type filter hook input priority 0; policy drop;
    ct state established,related accept
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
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
/// (from `ip -j -4 addr` in the host's namespace), loopback and link-local. A host network that
/// overlaps the egress network itself is not blocked (it is where the gateway is); the host's own
/// address in it is.
pub fn blocked(host_addrs_json: &str, egress: &Cidr) -> Result<Vec<Cidr>, String> {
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
            if !net.overlaps(egress) {
                out.push(net);
            }
            out.push(Cidr::parse(&format!("{ip}/32")).map_err(|e| e.to_string())?);
        }
    }
    out.sort_by_key(|c| (u32::from(c.addr), c.prefix));
    out.dedup();
    // nftables refuses overlapping intervals in a set: keep the widest.
    let mut kept: Vec<Cidr> = Vec::new();
    for c in out {
        if let Some(i) = kept.iter().position(|k| k.overlaps(&c)) {
            if c.prefix < kept[i].prefix {
                kept[i] = c;
            }
        } else {
            kept.push(c);
        }
    }
    Ok(kept)
}

/// The namespaces there are.
async fn namespaces(host: &impl Host) -> Result<Vec<String>, String> {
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

async fn ensure_ns(host: &impl Host, have: &[String], ns: &str) -> Result<(), String> {
    if !have.iter().any(|n| n == ns) {
        host.run(IP, &["netns", "add", ns], None).await?;
    }
    host.run(IP, &["-n", ns, "link", "set", "lo", "up"], None)
        .await?;
    Ok(())
}

/// Whether `link` exists in namespace `ns`.
async fn has_link_in(host: &impl Host, ns: &str, link: &str) -> bool {
    host.run(IP, &["-n", ns, "link", "show", link], None)
        .await
        .is_ok()
}

async fn nft(host: &impl Host, ns: &str, rules: &str) -> Result<(), String> {
    host.run(
        IP,
        &["netns", "exec", ns, "nft", "-f", "-"],
        Some(rules.as_bytes()),
    )
    .await
    .map(|_| ())
}

async fn forwarding(host: &impl Host, ns: &str) -> Result<(), String> {
    host.run(
        IP,
        &[
            "netns",
            "exec",
            ns,
            "sysctl",
            "-q",
            "-w",
            "net.ipv4.ip_forward=1",
        ],
        None,
    )
    .await
    .map(|_| ())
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
    pub mtu: u32,
}

/// Brings the router and egress namespaces in line: `routers` and `egress` exist and are set,
/// others are removed. Returns the bridge-side legs that exist (router legs, the egress leg).
pub async fn reconcile(
    host: &impl Host,
    routers: &[Router],
    egress: Option<&Egress>,
) -> Result<(), String> {
    let mut have = namespaces(host).await?;
    // Gone first: a router that goes frees its tag's transit link.
    for ns in &have {
        let ours_router = ns.starts_with(ROUTER_NS_PREFIX)
            && !routers.iter().any(|r| &router_ns(r.network) == ns);
        let ours_egress = ns == EGRESS_NS && egress.is_none();
        if ours_router || ours_egress {
            host.run(IP, &["netns", "del", ns], None).await?;
        }
    }
    have.retain(|ns| {
        !(ns.starts_with(ROUTER_NS_PREFIX) || ns == EGRESS_NS)
            || routers.iter().any(|r| &router_ns(r.network) == ns)
            || (ns == EGRESS_NS && egress.is_some())
    });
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
        let n = |args: &[&str]| {
            let mut v = vec!["-n", EGRESS_NS];
            v.extend_from_slice(args);
            v.into_iter().map(str::to_owned).collect::<Vec<_>>()
        };
        for args in [
            n(&["link", "set", EXT, "mtu", &mtu, "up"]),
            n(&["addr", "replace", &addr, "dev", EXT]),
            n(&[
                "route",
                "replace",
                "default",
                "via",
                &e.gateway.to_string(),
                "dev",
                EXT,
            ]),
        ] {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            host.run(IP, &a, None).await?;
        }
        // Addresses that the egress has but should not (an old address of the node).
        let shown = host
            .run(
                IP,
                &["-j", "-n", EGRESS_NS, "-4", "addr", "show", "dev", EXT],
                None,
            )
            .await?;
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&shown) {
            for a in v[0]["addr_info"].as_array().into_iter().flatten() {
                if let (Some(l), Some(p)) = (a["local"].as_str(), a["prefixlen"].as_u64())
                    && format!("{l}/{p}") != addr
                {
                    let old = format!("{l}/{p}");
                    host.run(
                        IP,
                        &["-n", EGRESS_NS, "addr", "del", &old, "dev", EXT],
                        None,
                    )
                    .await?;
                }
            }
        }
        forwarding(host, EGRESS_NS).await?;
        let host_addrs = host.run(IP, &["-j", "-4", "addr", "show"], None).await?;
        nft(
            host,
            EGRESS_NS,
            &egress_rules(&blocked(&host_addrs, &e.cidr)?),
        )
        .await?;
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
        host.run(IP, &["-n", &ns, "link", "set", LAN, "up"], None)
            .await?;
        host.run(IP, &["-n", &ns, "addr", "replace", &lan, "dev", LAN], None)
            .await?;
        forwarding(host, &ns).await?;
        nft(host, &ns, &router_rules()).await?;
        if egress.is_none() {
            continue;
        }
        let t = transit_port(r.network);
        if !has_link_in(host, EGRESS_NS, &t).await {
            host.run(
                IP,
                &[
                    "-n", EGRESS_NS, "link", "add", &t, "type", "veth", "peer", "name", UP,
                    "netns", &ns,
                ],
                None,
            )
            .await?;
        }
        let (outer, inner) = transit(r.tag);
        let outer_a = format!("{outer}/30");
        let inner_a = format!("{inner}/30");
        for args in [
            vec!["-n", EGRESS_NS, "link", "set", &t, "up"],
            vec!["-n", EGRESS_NS, "addr", "replace", &outer_a, "dev", &t],
            vec!["-n", &ns, "link", "set", UP, "up"],
            vec!["-n", &ns, "addr", "replace", &inner_a, "dev", UP],
        ] {
            host.run(IP, &args, None).await?;
        }
        let via = outer.to_string();
        host.run(
            IP,
            &[
                "-n", &ns, "route", "replace", "default", "via", &via, "dev", UP,
            ],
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
          {"ifname":"eth0","addr_info":[{"local":"10.0.2.51","prefixlen":24}]},
          {"ifname":"eth1","addr_info":[{"local":"203.0.113.5","prefixlen":24}]}
        ]"#;
        let egress = Cidr::parse("203.0.113.0/24").unwrap();
        let b: Vec<String> = blocked(json, &egress)
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        // The host's network and address; the egress network itself stays reachable, the host's
        // address in it does not.
        assert_eq!(
            b,
            [
                "10.0.2.0/24",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "203.0.113.5/32"
            ]
        );
        let rules = egress_rules(&blocked(json, &egress).unwrap());
        assert!(
            rules.contains(
                "elements = { 10.0.2.0/24, 127.0.0.0/8, 169.254.0.0/16, 203.0.113.5/32 }"
            )
        );
        assert!(rules.contains("ip daddr @blocked drop"));
        assert!(router_rules().contains("oifname \"up0\" masquerade"));
    }
}
