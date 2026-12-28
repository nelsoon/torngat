# Networks

Pre-alpha: the API, the addresses and the connection of instances to private and provider networks are there. This page
says what works today.

## Host networks

What each node's uplinks carry. One per uplink and VLAN:

```
POST /v1/platform/hostNetworks?host_network_id=n1-provider
{"spec": {"node": "n1", "uplink": "eno2", "vlan": 100, "mtu": 1500,
          "roles": ["provider"], "physnet": "physnet1"}}
```

- `uplink`: the NIC or bond on the node. Without `vlan`, untagged.
- `roles`: `platform` (nodes and controllers), `storage`, `provider` (provider networks of instances), `tenant`
  (overlays, later). One uplink may carry several; do not put `provider` on the untagged network of `platform`.
- `physnet`: for the provider role only: the physical network that this uplink reaches. Provider networks name it. A node has one host network per physnet. Node, uplink, VLAN and physnet cannot change.
- Node, uplink and VLAN cannot change.

## Provider networks

A network outside the platform that instances can be on directly:

```
POST /v1/platform/providerNetworks?provider_network_id=public
{"spec": {"physnet": "physnet1", "vlan": 200,
          "pool": {"scope": "external", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1",
                   "first": "203.0.113.10", "last": "203.0.113.200"},
          "tenants": true, "egress": true, "dns": ["203.0.113.53"]}}
```

- `pool.scope`: `external` (reaches outside your networks) or `internal`; not guessed from the addresses. Instances get
  addresses from `first` to `last`; the gateway is outside that range.
- Every customer reads the name and the `pool.scope` of a provider network with `tenants`, in the
  [catalog](../user/README.md#what-the-platform-offers). One without `tenants` is not in the catalog. A customer can still
  find out the range of an `egress` network, with or without `tenants`: a private network that overlaps it is refused. One
  with an instance on a provider network also learns that instance's address there and, by DHCP, the network's `dns`;
  instances on private networks are given the `dns` of the first `egress` network.
- `tenants`: projects may put instances on it (with a network of theirs naming it). **There is no inbound firewall yet**:
  instances on it are reachable, and filter themselves.
- `egress`: the nodes' NAT for private networks goes out by it.
  A project cannot make a private network overlapping an egress provider network's range (those addresses, its name
  servers among them, would be out of reach). Networks that exist when you mark a provider network `egress` are not
  checked: pick a range projects do not use.
- `dns`: up to 3 name servers, given by DHCP to instances on it, and to instances on private networks that go out by it
  (the first egress provider network by name). Can change.
- Two provider networks on the same physnet and VLAN cannot have overlapping addresses. Networks cannot be in 0/8, loopback, link-local, multicast or 240/4.
- Physnet, VLAN and pool cannot change; `tenants` and `egress` can. A provider network with addresses in use, or named by
  a project's network, cannot be deleted.
- `status.allocations`: the addresses given out, by instance uid. An address is freed when its instance is gone: one
  that is `deleting` still holds it, until its node has stopped it.
- A provider network whose address record cannot be read (one written by a later version) shows no addresses, says
  so in `status.message`, and cannot be deleted until that version is running again.

## Datapath

Each node runs Open vSwitch with one bridge, `br-int`, that only the agent's flows forward on (secure fail mode):

- Each network on the node has a VLAN tag on the bridge, chosen by the node; an instance interface is a port of its
  network's tag. Networks with the same addresses (two projects can have them) stay apart.
- Every instance port lets out only the instance's own MAC, its own address and ARP for it. IPv6, DHCP server replies
  and anything else from the guest are dropped.
- Instance interfaces: a tap per interface, `tgi…` (from the instance's uid), made by the agent and handed to QEMU as
  an open file. It goes when QEMU stops. Interfaces change only while an instance is stopped.
- DHCP: one process per node, `torngat-dhcp.service`, user `torngat-dhcp`, sandboxed, on a tap port of the bridge. It
  gets only the instances' DHCP requests, and answers each with the address the controller gave it (no pool, no
  leases). Its leases are in `/run/torngat-dhcp/leases.json`.
- `ovs-vsctl show` and `ovs-ofctl dump-flows br-int` show it all. The agent sets it again on each pass; changes made by
  hand are undone.

- Provider networks: the uplink of the node's host network for their physnet is a trunk port of the bridge, for their
  VLANs (an untagged provider network is its native VLAN). A provider network's VLAN is its tag on the bridge, so VLAN
  numbers must be unique across the physnets of one node: a provider network whose VLAN another one has on the node
  (or a second untagged one on an uplink) is left out, and the agent logs it. Frames from outside with the MAC of one
  of the node's guests are dropped. **An uplink that the host has an address on (IPv4 or IPv6,
  or on a VLAN or bond over it) is never taken** (it may be how the node reaches the controller): give provider networks their own NIC or bond.
- Private networks: each has a router on every node it has instances on, a network namespace `tgr-…` holding its first
  address. Routers go out through one egress namespace per node, `tg-egress`, which has the node's address on the egress
  provider network (given by the controller, in that network's `status.allocations` under the node's uid) and NATs
  everything to it. The egress never forwards to the host's own addresses and networks (read again on each pass), to
  loopback or to link-local addresses. If the egress network is one the host is on too, only DNS to the name
  servers is let through in it (the gateway is a next hop, not a destination): the other nodes may be there. IPv6 is dropped. Without an egress provider network, private networks have no way out.
- `ip netns`, `ip netns exec tg-egress nft list ruleset` show routers and NAT.
- Metadata: one process per node, `torngat-meta.service`, user `torngat-meta`, sandboxed, in the namespace `tg-meta`
  (address 169.254.169.254, leg `tgmeta` on the bridge). The flows of each instance port send its requests to
  169.254.169.254:80 there, with the port's own address in 169.254.192.0/18 (`external_ids:torngat-meta` on the
  port), and bring the replies back: the process knows each guest by its port. It serves what the agent fetched from
  the controller for the node's instances (SSH keys, user data), from `/run/torngat-meta` (root and `torngat-meta`
  only): a file for each instance, `<uid>.<generation>`, and `table.json`, which names the file of each port. An
  instance's port has these flows only once its file is there; until then its guest's requests get no answer, and
  the node's log says why (`cannot get the guest's SSH keys and user data`, `cannot write what the metadata service
  gives the guest`). Nothing else that a guest sends to 169.254.169.254 leaves the node, on a provider network
  neither: a service of your own at that address is not reachable from instances. The files take at most about
  320 KiB for each instance; if `/run` is full, no guest of the node gets its metadata.
  `ip netns exec tg-meta nft list ruleset` shows that only port 80 is open there.

**Keep tenants out of your internal networks by network design.** The egress namespace only has a leg on the egress
provider network: private networks reach what its gateway routes to, and nothing else. So the provider network's
gateway must not route to your management, platform or storage networks. Give provider networks their own VLAN and
range, and filter them upstream as you would any outside network. The blocking of the host's own networks above is a
safety net for a provider network set up on one of them, not a firewall. Services tenants should reach on internal
networks go through a proxy.

Private networks stay on their node until the tenant overlay: instances on one private network but on different nodes do
not reach each other.
