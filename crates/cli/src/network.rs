use std::net::Ipv4Addr;

use crate::common::{Crud, parse_name};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::network::{
    Cidr, HostNetworkSpec, IpPool, NetworkSpec, PoolScope, ProviderNetworkSpec, TrafficRole,
};

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetKind {
    /// A network of the project (needs --project)
    Project,
    /// What a node's uplink carries
    Host,
    /// A network outside the platform that instances can be on
    Provider,
}

#[derive(Args, Debug)]
pub(crate) struct NetworkArgs {
    /// Which networks
    #[arg(long, global = true, value_enum, default_value = "project")]
    pub(crate) kind: NetKind,
    #[command(subcommand)]
    pub(crate) cmd: NetworkCmd,
}

#[derive(Subcommand, Debug)]
pub(crate) enum NetworkCmd {
    #[command(flatten)]
    Crud(Crud),
    /// Create a network; the options that apply depend on --kind
    Create(Box<NetworkCreate>),
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub(crate) enum Role {
    Platform,
    Storage,
    Provider,
    Tenant,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum PoolKind {
    External,
    Internal,
}

/// Options of every kind of network. Each kind takes some; `NetworkCreate::body` refuses the others.
#[derive(Args, Debug)]
pub(crate) struct NetworkCreate {
    #[arg(value_parser = parse_name)]
    pub(crate) name: Name,
    /// host: node that has the uplink
    #[arg(long, value_parser = parse_name)]
    node: Option<Name>,
    /// host: NIC or bond on the node
    #[arg(long)]
    uplink: Option<String>,
    /// host, provider: VLAN id (untagged without)
    #[arg(long)]
    vlan: Option<u16>,
    /// host: MTU (default 1500)
    #[arg(long)]
    mtu: Option<u32>,
    /// host: what the uplink carries (repeatable)
    #[arg(long = "role", value_enum)]
    roles: Vec<Role>,
    /// host (provider role), provider: physical network
    #[arg(long, value_parser = parse_name)]
    physnet: Option<Name>,
    /// provider, project (private): addresses, a.b.c.d/n
    #[arg(long, value_parser = parse_cidr)]
    cidr: Option<Cidr>,
    /// provider: gateway, inside the CIDR
    #[arg(long)]
    gateway: Option<Ipv4Addr>,
    /// provider: first address given to instances
    #[arg(long)]
    first: Option<Ipv4Addr>,
    /// provider: last address given to instances
    #[arg(long)]
    last: Option<Ipv4Addr>,
    /// provider: whether the addresses reach outside your networks
    #[arg(long, value_enum)]
    pool_scope: Option<PoolKind>,
    /// provider: projects may put instances on it
    #[arg(long)]
    tenants: bool,
    /// provider: private networks go out by it
    #[arg(long)]
    egress: bool,
    /// provider: name server for DHCP (repeatable, at most 3)
    #[arg(long = "dns")]
    dns: Vec<Ipv4Addr>,
    /// project: use this provider network instead of private addresses
    #[arg(long, value_parser = parse_name)]
    provider_network: Option<Name>,
}

const DEFAULT_MTU: u32 = 1500;

impl NetworkCreate {
    /// The options that were given, by flag.
    fn given(&self) -> impl Iterator<Item = &'static str> {
        [
            ("--node", self.node.is_some()),
            ("--uplink", self.uplink.is_some()),
            ("--vlan", self.vlan.is_some()),
            ("--mtu", self.mtu.is_some()),
            ("--role", !self.roles.is_empty()),
            ("--physnet", self.physnet.is_some()),
            ("--cidr", self.cidr.is_some()),
            ("--gateway", self.gateway.is_some()),
            ("--first", self.first.is_some()),
            ("--last", self.last.is_some()),
            ("--pool-scope", self.pool_scope.is_some()),
            ("--tenants", self.tenants),
            ("--egress", self.egress),
            ("--dns", !self.dns.is_empty()),
            ("--provider-network", self.provider_network.is_some()),
        ]
        .into_iter()
        .filter_map(|(flag, set)| set.then_some(flag))
    }

    /// The request body for a network of `kind`, checked as the API checks it.
    pub(crate) fn body(&self, kind: NetKind) -> Result<Value, String> {
        let (allowed, what): (&[&str], _) = match kind {
            NetKind::Host => (
                &[
                    "--node",
                    "--uplink",
                    "--vlan",
                    "--mtu",
                    "--role",
                    "--physnet",
                ],
                "a host network",
            ),
            NetKind::Provider => (
                &[
                    "--physnet",
                    "--vlan",
                    "--cidr",
                    "--gateway",
                    "--first",
                    "--last",
                    "--pool-scope",
                    "--tenants",
                    "--egress",
                    "--dns",
                ],
                "a provider network",
            ),
            NetKind::Project => (&["--cidr", "--provider-network"], "a network of a project"),
        };
        if let Some(flag) = self.given().find(|f| !allowed.contains(f)) {
            return Err(format!("{flag} does not apply to {what}"));
        }
        let spec = match kind {
            NetKind::Host => self.host_spec()?,
            NetKind::Provider => self.provider_spec()?,
            NetKind::Project => self.project_spec()?,
        };
        Ok(json!({"spec": spec}))
    }

    fn host_spec(&self) -> Result<Value, String> {
        let spec = HostNetworkSpec {
            node: need(&self.node, "--node")?,
            uplink: need(&self.uplink, "--uplink")?,
            vlan: self.vlan,
            mtu: self.mtu.unwrap_or(DEFAULT_MTU),
            roles: self
                .roles
                .iter()
                .map(|r| match r {
                    Role::Platform => TrafficRole::Platform,
                    Role::Storage => TrafficRole::Storage,
                    Role::Provider => TrafficRole::Provider,
                    Role::Tenant => TrafficRole::Tenant,
                })
                .collect(),
            physnet: self.physnet.clone(),
        };
        spec.validate().map_err(|e| e.to_string())?;
        serde_json::to_value(&spec).map_err(|e| e.to_string())
    }

    fn provider_spec(&self) -> Result<Value, String> {
        let spec = ProviderNetworkSpec {
            physnet: need(&self.physnet, "--physnet")?,
            vlan: self.vlan,
            pool: IpPool {
                scope: match need(&self.pool_scope, "--pool-scope")? {
                    PoolKind::External => PoolScope::External,
                    PoolKind::Internal => PoolScope::Internal,
                },
                cidr: need(&self.cidr, "--cidr")?,
                gateway: need(&self.gateway, "--gateway")?,
                first: need(&self.first, "--first")?,
                last: need(&self.last, "--last")?,
            },
            tenants: self.tenants,
            egress: self.egress,
            dns: self.dns.clone(),
        };
        spec.validate().map_err(|e| e.to_string())?;
        serde_json::to_value(&spec).map_err(|e| e.to_string())
    }

    fn project_spec(&self) -> Result<Value, String> {
        let spec = match (self.cidr, &self.provider_network) {
            (Some(cidr), None) => NetworkSpec::Private { cidr },
            (None, Some(network)) => NetworkSpec::Provider {
                network: network.clone(),
            },
            _ => return Err("give --cidr (a private network) or --provider-network".into()),
        };
        spec.validate().map_err(|e| e.to_string())?;
        serde_json::to_value(&spec).map_err(|e| e.to_string())
    }
}

fn need<T: Clone>(v: &Option<T>, flag: &str) -> Result<T, String> {
    v.clone().ok_or_else(|| format!("{flag} is required"))
}

fn parse_cidr(s: &str) -> Result<Cidr, String> {
    Cidr::parse(s).map_err(|e| e.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tests::parsed;
    use crate::{Cli, Command};
    use clap::Parser;

    fn net_create(argv: &[&str]) -> (NetKind, Box<NetworkCreate>) {
        let mut v = vec!["network"];
        v.extend_from_slice(argv);
        match parsed(&v) {
            Command::Network(NetworkArgs {
                kind,
                cmd: NetworkCmd::Create(a),
            }) => (kind, a),
            _ => panic!("not a network create"),
        }
    }

    fn net_body(argv: &[&str]) -> Result<Value, String> {
        let (kind, a) = net_create(argv);
        a.body(kind)
    }

    #[test]
    fn host_network_bodies() {
        let body = net_body(&[
            "--kind",
            "host",
            "create",
            "n1-provider",
            "--node",
            "n1",
            "--uplink",
            "eno2",
            "--vlan",
            "100",
            "--role",
            "provider",
            "--role",
            "tenant",
            "--physnet",
            "physnet1",
        ])
        .unwrap();
        assert_eq!(
            body,
            json!({"spec": {"node": "n1", "uplink": "eno2", "vlan": 100, "mtu": 1500,
                "roles": ["provider", "tenant"], "physnet": "physnet1"}})
        );
        // Needed options, the API's checks, and options of other kinds.
        let with = |extra: &[&str]| {
            let mut v = vec!["--kind", "host", "create", "h"];
            v.extend_from_slice(extra);
            net_body(&v)
        };
        let err = |extra: &[&str], what: &str| {
            let e = with(extra).unwrap_err();
            assert!(e.contains(what), "{e}");
        };
        err(&["--uplink", "e", "--role", "platform"], "--node");
        err(&["--node", "n1", "--role", "platform"], "--uplink");
        err(&["--node", "n1", "--uplink", "e"], "role");
        err(
            &["--node", "n1", "--uplink", "e", "--role", "provider"],
            "physnet",
        );
        err(
            &[
                "--node",
                "n1",
                "--uplink",
                "e",
                "--role",
                "platform",
                "--cidr",
                "192.0.2.0/24",
            ],
            "--cidr does not apply to a host network",
        );
    }

    #[test]
    fn provider_network_bodies() {
        let all = [
            "--kind",
            "provider",
            "create",
            "public",
            "--physnet",
            "physnet1",
            "--vlan",
            "200",
            "--cidr",
            "203.0.113.0/24",
            "--gateway",
            "203.0.113.1",
            "--first",
            "203.0.113.10",
            "--last",
            "203.0.113.200",
            "--pool-scope",
            "external",
            "--tenants",
            "--egress",
            "--dns",
            "203.0.113.53",
        ];
        assert_eq!(
            net_body(&all).unwrap(),
            json!({"spec": {"physnet": "physnet1", "vlan": 200,
                "pool": {"scope": "external", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1",
                    "first": "203.0.113.10", "last": "203.0.113.200"},
                "tenants": true, "egress": true, "dns": ["203.0.113.53"]}})
        );
        // Each required option, left out.
        for flag in [
            "--physnet",
            "--cidr",
            "--gateway",
            "--first",
            "--last",
            "--pool-scope",
        ] {
            let at = all.iter().position(|a| *a == flag).unwrap();
            let v: Vec<&str> = all[..at].iter().chain(&all[at + 2..]).copied().collect();
            assert!(net_body(&v).unwrap_err().contains(flag), "{flag}");
        }
        // The gateway must be inside the addresses.
        let mut v = all.to_vec();
        let at = v.iter().position(|a| *a == "203.0.113.1").unwrap();
        v[at] = "198.51.100.1";
        assert!(net_body(&v).is_err());
        let mut v = all.to_vec();
        v.extend(["--node", "n1"]);
        assert!(net_body(&v).unwrap_err().contains("--node does not apply"));
        // Not a CIDR (host bits): refused by the command line itself.
        assert!(
            Cli::try_parse_from([
                "torngat",
                "network",
                "create",
                "x",
                "--cidr",
                "192.0.2.1/24"
            ])
            .is_err()
        );
    }

    #[test]
    fn project_network_bodies() {
        assert_eq!(
            net_body(&["create", "lan", "--cidr", "192.0.2.0/24"]).unwrap(),
            json!({"spec": {"private": {"cidr": "192.0.2.0/24"}}})
        );
        assert_eq!(
            net_body(&["create", "wan", "--provider-network", "public"]).unwrap(),
            json!({"spec": {"provider": {"network": "public"}}})
        );
        assert!(net_body(&["create", "x"]).is_err());
        assert!(
            net_body(&[
                "create",
                "x",
                "--cidr",
                "192.0.2.0/24",
                "--provider-network",
                "p"
            ])
            .is_err()
        );
        // /30 is too small; loopback is reserved.
        assert!(net_body(&["create", "x", "--cidr", "192.0.2.0/30"]).is_err());
        assert!(net_body(&["create", "x", "--cidr", "127.0.0.0/24"]).is_err());
        let e = net_body(&["create", "x", "--cidr", "192.0.2.0/24", "--egress"]).unwrap_err();
        assert!(
            e.contains("--egress does not apply to a network of a project"),
            "{e}"
        );
    }
}
