# Terms

The words this guide uses for the parts of a cluster, and what each one means. Use them the same way in your own
notes, tickets and questions. Where a word is often mixed up with a neighbour, the entry says how they differ.

- [The machines](#the-machines): node, plain node, cluster, cluster uid, agent, controller program, instance, volume
- [Roles](#roles): role, compute, controller, standby controller, automatic setup, registration
- [The controllers' store](#the-controllers-store): store, member, voter, learner, standby, leader, peer address
- [Membership](#membership): membership, member record and its states, held, cleared, clearing, removal, cleared mark, renew, reset
- [Backup and recovery](#backup-and-recovery): restore, recover-store, recovery code, recovery key
- [Software and access](#software-and-access): host image, platform extension, cluster level, join token, renewal token, administrator's key, boot attestation, sealed

## The machines

**Node**: one machine that runs the Torngat host image and has joined the cluster under a name of its own. Every
controller and every standby controller is a node; not every node is one of them. A node is not a member: "node" is
the machine, "member" is what a node is while it holds a copy of the controllers' store.
See [Nodes and join tokens](nodes.md) and [Add a node](nodes.md#add-a-node).

**Plain node**: a node that holds no copy of the store, because it has neither the controller nor the standby
controller role (or its membership ended). See [Standby controllers](nodes.md#standby-controllers).

**Cluster**: the controllers' store and the nodes that joined it. `torngatd init` makes it on the first node; a
[restore](#restore) makes a new one. See [Nodes and join tokens](nodes.md).

**Cluster uid**: the identity of one cluster. A [restore](#restore) makes a new cluster with a new uid;
[`recover-store`](#recover-store) keeps the same one. Both show its first 8 digits so you can check that you are
working on the cluster you mean. See [A cluster that lost most of its
controllers](backup.md#a-cluster-that-lost-most-of-its-controllers).

**Agent**: the program `torngatd run` (the unit `torngatd.service`) that every node runs as root. It holds the node's
identity and its connection to the controllers, and runs its instances, storage, networks and host updates. It is not
the [controller program](#controller-program). See [The programs of a node](nodes.md#the-programs-of-a-node).

**Controller program**: the program `torngatd controller` (the unit `torngat-controller.service`) that the agent
starts, as a user of its own, on a node that holds a copy of the store (a controller or a standby controller). It
holds the store and the cluster's keys; the serving program (`torngatd serve`, the unit
`torngat-controller-serve.service`) serves the operators' API and the endpoints, and the scheduling program (`torngatd schedule`,
the unit `torngat-controller-schedule.service`) places instances; the customers' program (`torngatd tenant`, the unit
`torngat-controller-tenant.service`) serves the customers' API; the operators' program (`torngatd platform`, the unit
`torngat-controller-platform.service`) serves nothing yet; all four start and stop with it. It is a program; the [controller role](#controller-role) is
what an administrator gives a node. See [The programs of a node](nodes.md#the-programs-of-a-node).

**Instance**: a virtual machine that the cluster runs. It is placed on a node with the compute role and runs there as
a unit of its own. See [Instances on a node](nodes.md#instances-on-a-node).

**Volume**: a disk, kept in a storage pool on a node and encrypted with a key of its own. The controller keeps its
key, under the platform key. See [Volume keys](storage.md#volume-keys) and [Storage for instances](storage.md).

## Roles

**Role**: what an administrator tells a node to do. Only an administrator sets roles, never the node. A node that
joins has none, those of its [registration](#registration) or those of the [automatic setup](#automatic-setup), and `torngat node set-roles` replaces the whole
list. See [Roles](nodes.md#roles).

**Compute role** (`compute`): the node runs instances. Only a node with it runs them. See [What a node runs from its
roles](nodes.md#what-a-node-runs-from-its-roles).

<a id="controller-role"></a>**Controller role** (`controller`): the node holds a copy of the store and the keys a
leader needs, votes, and can lead. A node with it is a *controller*. `torngatd init` gives it to the first node. See
[More controllers](nodes.md#more-controllers).

**Standby controller role** (`standby-controller`): the node holds a copy of the store but never votes nor leads. A
node with it is a *standby controller*, shortened to *standby*. The two differ in what the node may do: a controller
votes and can lead, a standby only keeps a copy. See [Standby controllers](nodes.md#standby-controllers).

<a id="placement"></a>**Eligible, ineligible** (a node's placement): whether new work goes to a node (new instances and
image imports) or to its `compute` role (new instances). An administrator sets it (`torngat node ineligible`,
`torngat node eligible`); `eligible` is the default. It stops and moves nothing already on the node, and the role's goes
with the role. See [Stop placing work on a node or on compute](nodes.md#stop-placing-work-on-a-node-or-on-compute).
Besides what is set, a role takes new work only when it is *ready*.

<a id="role-health"></a>**Ready, starting** (a role's health): whether a node runs a role it holds. `ready`: it does,
and the role takes new work; `starting`: given, not run yet; also `error`, `removing` and `unknown`. Shown in a node's
`status.roles`, never set by hand. See [What a node's states mean](nodes.md#what-a-nodes-states-mean).

<a id="reachability"></a>**Online, offline** (a node's reachability): whether the controller that leads hears the node.
`offline` after a minute without a heartbeat, `online` again once it is heard. Shown only (`REACHABLE` in
`torngat node list`, `status.reachability`); nothing is decided from it. See
[A node that is offline](nodes.md#a-node-that-is-offline).

<a id="automatic-setup"></a>**Automatic setup**: the roles an administrator sets for new nodes
(`torngat default-node-roles set`). A node receives them once, when it joins; changing the setting later changes no node
that has already joined. Only `compute`, `storage` and `gateway`. See [Give roles to new nodes
automatically](nodes.md#give-roles-to-new-nodes-automatically).

<a id="registration"></a>**Registration** (of a node, in advance): a name an administrator registers before the node
joins, with the roles and labels it receives at its join (`torngat node register`). Only a join token made for that name
joins it, and the join uses it up. It decides over the [automatic setup](#automatic-setup), also with no role. See
[Register a node in advance](nodes.md#register-a-node-in-advance).

## The controllers' store

**Store** (also: the controllers' store, the replicated store): the cluster's state (nodes, projects, instances,
volumes, wrapped volume keys), kept as a copy on every controller and every standby. "The controllers' store" is the
term. See [Standby controllers](nodes.md#standby-controllers) and [Back up and restore the cluster](backup.md).

**Member**: a node that holds a copy of the store, as a controller or a standby. Each member has a number of its own,
never given to another member, also after it leaves. A node can stop being a member and become one again, under a new
number. See [See the members](nodes.md#see-the-members).

**Voter**: a controller that takes part in the votes of the store. The store works only while a majority of its
voters answer. A voter can lead. A standby is never a voter. See [More controllers](nodes.md#more-controllers).

**Learner**: a member that receives the store but does not vote. A standby stays one; a controller is one while it is
added, until it becomes a voter. See [See the members](nodes.md#see-the-members).

**Standby**: see the [standby controller role](#roles). In lists and in the API a standby's kind is `non_voting`, and a
controller's is `controller`.

**Leader** (also: the controller that leads): the one voter that leads the store at a given moment. The nodes follow
it. The API answers on every controller, but one that does not lead sends the client on to the one that does. See
[More controllers](nodes.md#more-controllers).

**Peer address**: the address, with a port (7445 by default), where the other members reach a member. It is set with
`--peer-address`. See [Network](nodes.md#network).

## Membership

**Membership**: a node's being a member, from the moment it is told until it ends. A node has at most one at a time;
giving the role again makes a new one, with a new number. See [Standby controllers](nodes.md#standby-controllers).

**Member record**: what the store keeps of one membership: number, node, kind, state and address. `status.member` on
a node and `torngat member list` show it. Its states:

| State | Meaning |
|---|---|
| `adding` | the role was given; the node is making its key and an empty copy |
| `learner` | the node is in the store's group and receives the store |
| `ready` | a standby that has caught up |
| `voter` | a controller that votes |
| `removing` | the role was taken away; the member is being taken out |
| `removed` | taken out for good; it stays so, and its number is never given again |

See [Standby controllers](nodes.md#standby-controllers).

**Membership held, cleared, clearing**: what a node reports of its own membership, in `status.membership`. `held`: it
is a member. `cleared`: its membership ended and the directories of the controller program and the serving program were
emptied. `clearing`: it ended and one of them is not emptied yet, with a reason. `{}`: it never held one. It is the node's word, not proof that the
keys are gone. See [A node reports what it holds](changes.md#a-node-reports-what-it-holds-of-the-stores-membership).

**Removal**: of a *member*, taking its role away (or `torngat member renew`) ends its membership: the record becomes
`removing`, then `removed`. Of a *node*, `torngat node delete` ends the node's identity and frees its name; it is
refused while a membership is not `removed`. See [Removing a controller](nodes.md#removing-a-controller) and [Remove a
node](nodes.md#remove-a-node).

**Cleared mark**: a note a node keeps in its own state when a membership ends (also after `torngatd member reset`), so
that it does not join again under the number it left or a lower one. A new number, from `torngat member renew` or from
giving the role again, lets it join. See [Clear a standby's copy](nodes.md#clear-a-standbys-copy).

<a id="renew"></a>**Renew** (a standby): `torngat member renew <node>` gives a standby a fresh copy of the store, from
the controller, while the node keeps running: its membership ends and the controller makes a new one, under a new
number. It is for use inside a running cluster. A certificate is also "renewed" before it expires, which is another
thing. See [Give a standby a fresh copy](nodes.md#give-a-standby-a-fresh-copy).

**Reset** (`torngatd member reset`): run as root on a node with `torngatd` stopped, it deletes the node's copy of the
store, its member certificate and member key, its server keys and image uploads, and its membership. It is for a copy that belongs to another cluster
(after a restore) or to a cluster that is gone; inside a running cluster use [renew](#renew). See [Clear a standby's
copy](nodes.md#clear-a-standbys-copy).

## Backup and recovery

<a id="restore"></a>**Restore** (`torngatd restore`): makes a new cluster from a backup, on a new machine or in place
on a stopped node. Every membership of the old cluster ends. It needs the recovery code and an administrator's key
(`--admin-key`). See [Restore](backup.md#restore).

<a id="recover-store"></a>**Recover-store** (`torngatd recover-store`): when most voters are lost for good, keeps the
same cluster (same uid, same keys) from the copy of the one controller that remains, often newer than a backup. For
disaster recovery only: if the other controllers are only down, bring them back. See [A cluster that lost most of its
controllers](backup.md#a-cluster-that-lost-most-of-its-controllers).

**Recovery code**: the secret that `torngatd init` shows once. It opens the cluster's backups, and only it does. Store
it away from the cluster and from the backups. It is not the recovery key. See
[Recovery code](backup.md#recovery-code).

**Recovery key**: the secret that `torngat-seal-root` shows once for a node. It unlocks that node's disk when the TPM
refuses. It is not the recovery code. See [Recovery key](disk-encryption.md#recovery-key).

## Software and access

**Host image**: the operating system a node runs. The system disk holds two copies, the one that runs and room for
the next version. A node's *host version* is the version of its image. See [Two copies of the operating
system](changes.md#two-copies-of-the-operating-system), [Updating a node's operating
system](changes.md#updating-a-nodes-operating-system) and [Target host version](nodes.md#target-host-version).

**Platform extension**: the platform (`torngatd` and its services) as a file of its own on a node, installed with
`torngat-install-extension` without a reboot. It is signed, and a node refuses an older one. It is not the host image.
See [Updating the platform](changes.md#updating-the-platform).

**Cluster level**: the release (`year.release`) that every controller and standby runs. The leader raises it once
every member reports that release or a higher one; it never goes down, and `torngat level hold` keeps it from rising.
See [The cluster level](changes.md#the-cluster-level).

**Join token**: a secret that lets one node join. The one `torngatd init` writes is for 24 hours; others are made
through the API. See [Add a node](nodes.md#add-a-node).

**Renewal token**: lets a node whose certificate expired get a new one. It is not a join token. See [A node whose
certificate has expired](nodes.md#a-node-whose-certificate-has-expired).

**Administrator's key** (also: admin key, `--admin-key`): the key that makes an administrator, who can do everything on the platform and nothing inside a customer's
organization ([more](organizations.md#what-you-cannot-do-in-a-customers-organization)).
The cluster keeps only its fingerprint; the key stays in a file on your own machine. It replaced the *admin token*, an
older name for what is now this key. See [Administrator keys](cli.md#administrator-keys).

**Boot attestation**: what a node proves, with its TPM, about how it booted, when it joins. See [Boot
attestation](nodes.md#boot-attestation).

**Sealed**: a node whose root file system is encrypted with a key that its TPM holds (`torngat-seal-root`). See
[Secure Boot, TPM and the recovery key](disk-encryption.md).
