# Nodes and join tokens

`torngatd init` makes the first node, the controller, and writes on it, in `/var/lib/torngat`, `join-token`: for one
node, for 24 hours. It writes no credential of the administrator: the cluster keeps only the fingerprint of the key
given with `--admin-key` ([Administrator keys](cli.md#administrator-keys)).

`torngatd init` gives this first node the roles `controller` and `compute`, so that a single machine runs
instances at once. `--roles controller` (or any comma-separated list of the [roles below](#roles)) chooses
otherwise.

`torngatd init --peer-address <ip>[:<port>]` (port 7445 by default) records where the cluster's other controllers
will reach this one, [standby controllers](#standby-controllers) included. It is required, and cannot be changed
later: give one of this machine's own addresses that the other controllers can reach.

## Names

Every node needs its own name: lowercase letters, digits and `-`, starting with a letter. A name can be used again once
its node is [removed](#remove-a-node).

## Add a node

Install and seal it, then:

```sh
torngatd join --name n2 --controller <controller> --token-file <file>
systemctl start torngatd
```

Once `torngatd join` is done the node is listed, in phase `joining`, with no role, with the roles and labels you
registered for it ([Register a node in advance](#register-a-node-in-advance)) or with the roles you set for new
nodes ([Give roles to new nodes automatically](#give-roles-to-new-nodes-automatically)); it becomes `active` when
`torngatd` first connects to the controller ([Roles](#roles)). A node that never connects stays `joining` until you
[remove it](#remove-a-node).

A token works for one node. By default nodes must hold their key in a TPM that the controller can
trust, in one of two ways:

- the maker's CA certificates, given to `torngatd init --tpm-ca <file>` (they cannot be added later; for a TPM
  of another maker, use the second way);
- a token made for that TPM. Read its pin on the new node with `torngatd tpm-pin` and pass it as
  `ek_sha256`.

While nodes must hold their key in a TPM, a node whose root file system is not sealed yet, or was made without a TPM,
is refused, and its token kept: seal it first, or reinstall it with its TPM turned on for a root made without a TPM. A
machine that does not run the platform image, a node of the previous release, or a modified node reports no unsealed
root and is not refused ([disk encryption](disk-encryption.md#the-nodes-identity-key)).

On a node with its key in the TPM, `torngatd` runs with a child, `torngatd tpm-helper`: only that child opens the
TPM and signs with the key, so the programs `torngatd` runs (lvm, cryptsetup, systemctl) cannot reach it. If it
stops, it is started again at the next connection.

Make a token from your own machine ([the API](install.md#the-api)), with your administrator's key file and your copy
of the CA ([Connect](cli.md#connect)); with `node`, only a node of that name can use the token:

```sh
curl -sS --cert ~/.config/torngat/admin.pem \
  --cacert ~/.config/torngat/ca.pem --resolve platform.torngat:8444:<controller address> \
  -H 'Content-Type: application/json' \
  --data '{"node": "n2", "ttl_seconds": 3600, "ek_sha256": "<pin>"}' \
  https://platform.torngat:8444/v1/platform/joinTokens
```

The answer's `token` is what the node needs: write it to a file only root can read, and delete it after joining.

A token with `node` is refused while a node of that name exists, joined or only enrolled (`the node n2 exists: a
token for its name is made once it is removed`), and nothing is made. To replace a machine and keep its name,
[remove the node](#remove-a-node) first, then make the token for the new machine. Removing a node also deletes the
tokens made for its name that were not used, so a token made for one machine never lets in another one under that
name. A token without `node` is not concerned, and neither is a name you only
[registered in advance](#register-a-node-in-advance).

| Operation | Request |
|---|---|
| List nodes | `GET /v1/platform/nodes` |
| Set a node's roles or target host version | `PATCH /v1/platform/nodes/{node}` ([Roles](#roles), [Target host version](#target-host-version)) |
| Roles new nodes receive | `GET`, `PUT /v1/platform/settings/defaultnoderoles` ([Give roles to new nodes automatically](#give-roles-to-new-nodes-automatically)) |
| Register a node in advance, list, delete | `POST /v1/platform/nodeRegistrations?node_registration_id={node}`, `GET /v1/platform/nodeRegistrations[/{node}]`, `DELETE /v1/platform/nodeRegistrations/{node}` ([Register a node in advance](#register-a-node-in-advance)) |
| Set a node's labels | `PATCH /v1/platform/nodes/{node}` with `{"etag": ..., "labels": {...}}` ([Labels](#labels)) |
| List, revoke tokens | `GET /v1/platform/joinTokens`, `DELETE /v1/platform/joinTokens/{id}` |
| Renewal token for a node whose certificate expired | `POST /v1/platform/nodes/{node}:renewalToken` ([below](#a-node-whose-certificate-has-expired)) |
| Allow nodes without a TPM | `PUT /v1/platform/settings/tpm` with `{"required": false}` (weaker) |
| Boot attestation setting | `GET`, `PUT /v1/platform/settings/boot` ([Boot attestation](#boot-attestation)) |

## Boot attestation

With its TPM as witness, a node proves to the controller what it booted: Secure Boot was on, the firmware's Secure
Boot lists (PK, KEK, db) held only certificates you accept, and every boot component (boot loader, kernel image, option
ROMs) was verified by a certificate you accept for booting, and by nothing else. The node's TPM signs the values of
PCR 7 and PCR 11 over a fresh number the controller chose, with a key the join proved to be in that TPM, and the node
sends its boot event log; the controller checks that the log gives the PCR 7 the TPM signed, then reads the Secure
Boot state from it.

It is checked when a node joins. While boot attestation is **required**, a node that cannot prove its boot, or whose boot is
not accepted, is refused and its token kept. While it is not required, the node joins anyway and the result is shown.

The setting is at `/v1/platform/settings/boot`:

```json
{"required": true, "pk": ["<sha256>"], "kek": ["<sha256>", "..."], "db": ["..."], "boot": ["..."]}
```

Each list holds the SHA-256 of a certificate's DER encoding (64 lowercase hex digits), at most 64 per list: `pk`, `kek`
and `db` are the certificates accepted in the firmware's list of that name (every certificate there must be in its list;
an entry that is not a certificate, such as an image hash in db, is not accepted); `boot` are the certificates accepted
to verify boot components (each must also be in db). `torngatd init` records those of its own machine's boot, prints the SHA-256 and
the subject of each (so that you can tell a vendor's certificate from a test key), and makes boot attestation required when TPMs are; on a machine without Secure Boot or without a boot event log it makes
it optional and says so (`--boot-attestation required` refuses instead, `--boot-attestation optional` never requires it). A boot
event log that is there but cannot be read (or is larger than 1 MiB, or does not parse) stops `init` while TPMs are
required: fix it, or choose `--boot-attestation optional`. A cluster made before
boot attestation has no setting: it then counts as required when TPMs are, with nothing accepted, so no node can join until
you set it (see [Updates and changes](changes.md#boot-attestation-at-join)).

Change it with the CLI ([cli](cli.md#boot-attestation)), for instance when you rotate a Secure Boot key: accept the new
certificate before any node boots with it, and stop accepting the old one once none does.

```sh
torngat boot show
torngat boot add-signer db --cert new-db.pem       # lists: pk, kek, db, boot
torngat boot add-signer boot --cert new-db.pem
torngat boot remove-signer boot --cert old-db.pem
torngat boot set-required true                     # or false
```

While boot attestation is required, a change that would refuse every join (a list that accepts nothing) or that accepts a
certificate for boot without accepting it in db is refused, and `torngat boot show` says when the setting as it stands
refuses every join. To fill the setting in from nothing, set it not required first, add the certificates, then require
it. Each command reads the setting and writes it back only if nobody changed it meanwhile: if someone did, it is
refused (`409`), and you run it again. A node whose key is in a file cannot prove its boot: while boot attestation is required,
such a node cannot join.

What a certificate in `boot` accepts, in practice: every boot component that certificate ever signed, older versions
included, since the revocation list (`dbx`) is not judged. A certificate you add for add-in cards (their option ROMs)
accepts every boot loader it signed too. Machines that boot through an intermediate loader with its own list of keys
(a loader that verifies the kernel against keys other than db) are refused, with the reason `unsupported_log`.

`torngat node get <node>` shows the last check in `status.boot`: `time`, `result` (`passed`, `failed`, `cannot_prove`
or `no_answer`), `reason` when it did not pass, and, when the TPM vouched for them, `pcr7`, `pcr11` (hex) and the TPM's
`reset_count`, `restart_count` and `clock_safe`. PCR 11 (what the operating system's own boot measured) and the counters
are shown and judged by nothing: `passed` does not cover them. Only
administrators can read it. `cannot_prove` means the node has no TPM key, joined before boot attestation (join it again to
give it one), or runs a release that cannot answer. The reasons are listed in
[troubleshooting](troubleshooting.md#boot-attestation).

What a check proves is the boot as it was when the TPM signed: not what was done on the node since (root on the node
can still change it while it runs), not which signed version of the operating system booted, and nothing about the
revocation list (`dbx`). Nodes are not checked again by themselves yet, and a failed check does nothing more than show
it. The controller's own machine is not checked: you set it up yourself.

The check also trusts that the machine's firmware started the TPM and recorded this boot in it. Where it does not,
someone with root on the node can write the values the check reads and present a matching log, and the node passes:

- TPM support turned off in the firmware, or a separate TPM module the firmware does not use;
- firmware that leaves the TPM's values cleared after the machine sleeps and wakes (a known kind of firmware bug: keep
  the firmware up to date);
- a machine started in legacy (non-UEFI) mode.

Keep TPM support on in every node's firmware, boot in UEFI mode only, and keep the firmware updated. Accepting only
certain TPM makers for controllers, and using the TPM's reset and restart counts to notice a TPM cleared without a
reboot, are not built yet.

## Roles

A node does what its roles say; its roles are set by an administrator alone, never by the node:

| Role | Effect |
|---|---|
| `compute` | instances are placed on the node, and only a node with it runs them: the virtual machines, their network and their consoles ([What a node runs from its roles](#what-a-node-runs-from-its-roles)) |
| `standby-controller` | the node becomes a member of the controllers' store that never votes nor leads ([Standby controllers](#standby-controllers)) |
| `controller` | on the first controller, set by `torngatd init`: it changes nothing there. On another node, the node becomes a controller: it receives a copy of the store and the keys a leader needs, then votes ([More controllers](#more-controllers)) |
| `storage`, `gateway` | names with no effect today |

**A node that joins has no role**, unless you registered it in advance
([below](#register-a-node-in-advance)) or set roles for new nodes ([below](#give-roles-to-new-nodes-automatically)).
It shows in `torngat node list` as soon as its join is done, in phase `joining`,
and becomes `active` when it first connects. Nothing is placed on a `joining` node, and it is not counted as
connected, even if you give it roles already. You can give it `compute`, `storage` or `gateway` then; `controller`
and `standby-controller` are refused until it is `active`. Taking `compute` away from a `joining` node removes the
role at once: nothing can have been placed there, so no [removal of compute](#take-compute-away-from-a-node) opens.
No instance is placed on an `active` node until you give it `compute`. A node without `compute` still receives image imports, and volumes
and their keys on a storage pool that an administrator created on it, but runs no instance ([What a node runs from its
roles](#what-a-node-runs-from-its-roles)):

```sh
torngat node set-roles n2 compute
torngat node set-roles n2 controller,compute   # replaces the roles it had
torngat node set-roles n2 none                 # no role
```

`set-roles` is `PATCH /v1/platform/nodes/{node}` with `{"spec": {"roles": ["compute"]}}`: the list is all the roles the
node is to have, and what the body does not name stays (the [target host version](#target-host-version), the
[placement](#stop-placing-work-on-a-node-or-on-compute), the [labels](#labels), which the same call can change). An
unknown role name is refused, and the `profile` of the node's spec cannot be changed. When someone else changes the
roles at the same moment, yours is refused (`409`), so that it does not undo theirs: look at the node, then send it again.

Removing a role means the node stops doing that role's work. Taking `compute` away is never refused for the
instances on the node: it opens a [removal of compute](#take-compute-away-from-a-node), which stops none of them.
Adding roles and removing the other roles are not refused either. The scheduler reads the roles once per pass and
places every pending instance of that pass from that reading, and a pass is not bounded in time. So after you remove
`compute`, the pass that was running can still place **any number** of instances (with their volumes) on the node.
Nothing is lost: the removal lists them, and they are part of it like the others.

### Give roles to new nodes automatically

You can set the roles every node receives when it joins, so that a new machine takes instances without a
`set-roles` of its own:

```sh
torngat default-node-roles show                      # {"roles": [], "etag": "..."}: no role, the default
torngat default-node-roles set compute         # every node that joins from now on gets compute
torngat default-node-roles set compute,storage
torngat default-node-roles set none            # back to no role
```

- **Only at the join.** A node receives these roles in the same step as its join, and never afterwards. Changing the
  setting changes no node that has already joined, and a node whose roles you change keeps your change: restarting
  it, or a change of the controller that leads, never gives the roles back. A node that is
  [removed](#remove-a-node) and joins again is a new node and receives them again.
- **Only `compute`, `storage` and `gateway`.** `controller` and `standby-controller` are refused: give them to a node
  once it is `active`, with `torngat node set-roles`. `storage` and `gateway` have no effect today.
- **A node that receives `compute` this way** takes instances once its role is `ready`, a few seconds after the node
  reports it `active` (see [what a node's states mean](#what-a-nodes-states-mean)), with no other step of yours.
  So while the setting holds `compute`, **a join token is worth that role**: the machine that joins with it runs
  tenants' instances and receives the keys of their volumes. Make tokens [for one node](#add-a-node) (`node`), short
  lived, and for its TPM where you can.
- **A machine that must not get these roles** (a future controller, for example): best, [register it in
  advance](#register-a-node-in-advance) with no role (`torngat node register <node>`): its registration decides,
  not this setting. Or run
  `torngat default-node-roles set none` before its `torngatd join`, and set the roles back once it has joined. The
  setting is for the whole cluster: any other node that joins meanwhile also gets no role. Otherwise, run
  `torngat node set-roles <node> none` after `torngatd join` and **before** you start `torngatd` on it: nothing is
  placed on a `joining` node, and taking `compute` away then removes it at once. Once `torngatd` has connected, the
  node is `active`, and taking `compute` away opens a [removal of compute](#take-compute-away-from-a-node).
- If the setting changes while a node joins, the join uses the new value. If it keeps changing, the join is refused
  with "the setting for new nodes or the registration of this node changed during the join: retry" and its token is
  kept: run `torngatd join` again.
- The controller logs each join with the roles the node received (`roles=compute, from the automatic setup`, or
  `roles=none`). If the stored setting cannot be read (written by another release, for example), nodes join with no
  role and the controller logs an error; `torngat default-node-roles show` then fails, and `torngat default-node-roles set`
  replaces the value.

The API takes the same setting at `/v1/platform/settings/defaultnoderoles`: `{"roles": ["compute"]}`. Send back the `etag`
that `GET` gave to make the change only if nobody changed it since (`409` otherwise). Only an administrator can read
or change it.

### Register a node in advance

You can register a node before it joins, under the name it will join with, with the roles and labels it receives at
its join:

```sh
torngat node register n5 --roles compute --label rack=r12 --label zone=a
torngat node register n6                     # no role at all, whatever the roles for new nodes say
torngat node registrations                   # the registrations not used yet
torngat node unregister n6                   # delete one
```

- **Only a token made for that name joins it.** Make the token with `node` set to the name ([Add a node](#add-a-node));
  a token without a name, or for another name, is refused as any bad token ("invalid join token") and kept. The
  controller's log says why. A token can still be made for the node's TPM too (`ek_sha256`), as for any node.
- **Used up by the join.** The node's record takes the registration's roles and labels in the same step as its join,
  and the registration is deleted in that step: it is never left beside the node. The
  [roles for new nodes](#give-roles-to-new-nodes-automatically) are not used for a registered node, also when the
  registration has no role. A node [removed](#remove-a-node) and joined again under the same name is a new node:
  nothing of the registration remains.
- **Only `compute`, `storage` and `gateway`**, as for new nodes; `controller` and `standby-controller` are refused.
  Labels follow the rules of every object's labels: lowercase keys of letters, digits, `-`, `_` and `.`, at most 64
  labels; keys at most 63 bytes, values 255. `torngat node register` and `set-labels` refuse a key given twice.
- **Not for a node that exists.** A name that has a node, or that is enrolled, is refused ("the node exists: use
  `torngat node set-roles`"); change its roles with `set-roles` and its labels with `set-labels`. A name already
  registered is refused too: there is no change of a registration, delete it and register again.
- **It never expires.** It stays listed until the node joins or you delete it.
- If the registration is deleted or made again while its node joins, the join uses what is there when it writes.
  A registration that cannot be read (written by another release) refuses the join of its name: delete it and
  register again. `torngat node registrations` leaves it out, and the controller logs it.
- A TPM fingerprint, a serial number or a BMC address cannot be registered yet: the API refuses them ("not in this
  release").

The API takes a registration at `POST /v1/platform/nodeRegistrations?node_registration_id=n5` with
`{"roles": ["compute"], "labels": {"rack": "r12"}}` (`roles` is required, `[]` for none) and shows it as
`{"name": "n5", "roles": [...], "labels": {...}, "create_time": "..."}`. Only an administrator can read, make or delete
them.

### Labels

A node's labels are yours to set, as on any object; nothing in the platform decides from them yet:

```sh
torngat node set-labels n2 rack=r12 zone=a   # replaces its labels
torngat node set-labels n2 none              # removes them all
```

In the API, `PATCH /v1/platform/nodes/{node}` with `{"labels": {"rack": "r12", "zone": null}}` sets one label and removes
another; those it does not name stay. `set-labels` reads the node and removes each label you do not give. A node being
removed takes no change. What a node reports never changes its labels.

### Stop placing work on a node or on compute

A node's placement says whether new work goes to it. It is `eligible` (the default) or `ineligible`, for the node
itself and for its `compute` role:

```sh
torngat node ineligible n2                  # no new instance and no new image import on n2
torngat node ineligible n2 --role compute   # no new instance on n2; image imports still come
torngat node eligible n2 --role compute
torngat node eligible n2
```

| Closed | New instances | New image imports |
|---|---|---|
| the node (`ineligible n2`) | none | none |
| `compute` (`ineligible n2 --role compute`) | none | still placed there |

What is closed is the stricter of the two: a node that is `ineligible` takes no new instance whatever its `compute`
says. `torngat node list` shows the node's own placement in its `PLACEMENT` column; `torngat node get` shows both
(`spec.placement`, and `spec.role_placement` for `compute`). Each change is in the controller's log, with the
fingerprint of the administrator's key that made it, or, for a person, what they are called and the uid of their identity
provider.

**What it does not do.** Nothing on the node is stopped or moved, and the node is not told:

- an instance of the node that is stopped and started again starts there;
- a new disk for an instance on the node is placed there;
- what you create on the node by name (a storage pool, a host network) is accepted;
- role changes, [roles for new nodes](#give-roles-to-new-nodes-automatically) and memberships are not refused;
- an image import already running goes on.

A scheduler or image pass that was already running when you made the change can still place an instance or an
image import on the node.

**Only for `compute`, and only while the node has it.** Any other role is refused (`only compute takes a placement in
this release`), and so is `--role compute` on a node without `compute`: give the role first, then close it. A
registration in advance carries no placement.

**It goes with the role.** When you take `compute` away, its placement is dropped in the same write that opens the
[removal of compute](#take-compute-away-from-a-node). When you give `compute` back, it is `eligible` again. To keep
a node closed across role changes, close the node, not the role: role changes never change the node's placement.

**Through the API.** The placement is part of the node's spec:
`{"etag": ..., "spec": {"placement": "ineligible", "role_placement": {"compute": "ineligible"}}}`. To open it again send
`"placement": "eligible"`, and `"role_placement": {"compute": "eligible"}` (`null` is refused). An `eligible` one is
returned and stored without the field.

- A change of either needs the node's **etag**: without one it is refused (`this body changes the node's placement (or
  its compute's), which would reopen or close it: leave it out, or send the etag`). A body that leaves the fields out
  changes neither. A status report of the node between your read and your write
  changes the etag (`409`): read again. The `eligible` and `ineligible` commands do that by themselves.
- A body that takes `compute` away may carry its stored placement (it is dropped) or leave it out; one that carries
  another value for it is refused. Taking `compute` away needs no etag, as before.
- `maintenance` is a word of the format for a later release, and refused (`maintenance is not in this release`).
- When you remove a node, it is made `ineligible` with its phase; if the removal is refused or fails, it is put back
  as it was.

### What a node's states mean

Besides what you set, a role takes new work only when it is **ready**. `compute` that is starting, being removed or in
error is `ineligible` by itself, without changing what you set: `torngat node get <node>` shows each role in
`status.roles`, with why. `torngat node set-roles`, `eligible` and `ineligible` print one line per role after the
change, for example:

```
node n2: compute: ineligible (starting); starting: the node has not taken the role yet
node n2: compute: ineligible (set on the node); ready, 12 instance(s)
node n2: compute: eligible; ready, 12 instance(s)
```

Each role's entry has a `placement` (for `compute` only: `set`, what you set; `effective`, what decides; `from`, which
of `node`, `role` or `health` closed it; with `health`, a `reason`) and a `health`:

| Health | What it means | `reason` |
|---|---|---|
| `starting` | the role is given and the node does not run it yet | `not_reported` (the node has said nothing of it: just given, a report that was refused, or after a restore), `not_started` (the node has not taken the role yet) |
| `ready` | the node runs it; `instances` is how many the node keeps | |
| `error` | the node says it cannot do the role's work | `no_acceleration` ([below](#a-node-without-hardware-acceleration)); a word a later release adds is shown as it comes; `member_error` for a member role whose membership cannot be told; `cannot_catch_up` for a member role whose copy of the store cannot catch up by itself ([A controller that was away too long](#a-controller-that-was-away-too-long)); `store_unanswered` for the `controller` role of the node of the controller that leads, while its scheduler places nothing because its store does not answer it in time, and `scheduler_not_running` while its scheduling program does not run ([A paused scheduler](#a-paused-scheduler)); `customers_api_not_running` for the `controller` role of any controller on which the customers' API does not run ([A controller without the customers' API](#a-controller-without-the-customers-api)). A role with several shows one: `member_error`, then `cannot_catch_up`, then the scheduler's, then `customers_api_not_running` |
| `removing` | the role is being taken away; `removal` and `holders` say where its removal is | `waiting`, `force_waits`, `forced`; `node_still_holds` (the role is gone and the node still keeps its compute side) |
| `unknown` | it cannot be told | `node_offline` (the node is offline, [below](#a-node-that-is-offline)), `later_state` (the node reports a state of a later release), `removal_unreadable` (the record of its removal cannot be read) |

`since` is when the role entered its health (for `removing`, its removal's time), and `message` is a sentence for you:
scripts should read `state` and `reason`, whose words do not change; the message may. Placement reasons are the health
state that closed the role (`starting`, `removing`, `error`, `unknown`); `needs_configuration` is reserved for a later
role and never shown in this release. The `controller` and `standby-controller` roles show their membership of the
store (`starting` while it is added or learns, `ready` once it is ready or votes); `storage` and `gateway` are listed by
name only, as they do nothing yet.

### A node that is offline

`torngat node list` shows in `REACHABLE` whether the controller that leads hears the node: `online`, or `offline` once
it has heard nothing from it for a minute (a node sends a heartbeat every 2 seconds). `-` is a node that has not
connected since this release. `torngat node get <node>` shows it in `status.reachability`: `state`, `since` (when it
changed), and with `offline`, `last_seen` (when the leader last heard the node; absent if that controller never did).

- A minute is three times the longest a node waits between its ordinary attempts to connect (20 seconds, see
  [Connection to the controller](#connection-to-the-controller)): a controller that restarts, or another controller
  that takes over the lead, shows no node offline. A controller that has just taken over the lead calls no node
  offline before it has led for a minute, and the minute restarts after any failed confirmation of its lead (such as
  a majority lost for a moment); a node that was offline stays so until it is heard.
- A node whose controller refuses its version of the control protocol waits a minute more before each new attempt:
  while the versions do not match, it shows offline, which it is.
- The node is `online` again at its next connection, or within seconds of its next heartbeat.
- Only an `active` node's reachability is kept up to date. A node being deleted (`decommissioned`) keeps the last one
  shown until its record is deleted: a node that is leaving is not reported offline.
- While a node is offline, each of its roles shows `unknown` with the reason `node_offline`, its health as last known
  under `last` and the time the leader last heard the node as `last_time`, for example `compute: ineligible (unknown);
  unknown: the node is offline; it was ready`. A role being taken away stays `removing`, with the node's last report
  under `last` (`off` when it keeps nothing of the role).
- It is shown only: nothing is decided from it. New instances stopped going to the node 10 seconds after its last
  heartbeat already, and they go to it again as soon as it is heard. Instances on it are not moved or stopped.
- It is the leader's view: a node that the leader cannot reach (a network cut between them) and that still runs its
  instances shows offline.
- Writing it changes the node's etag, as a node's connection does: an update made with the etag read before is refused
  with `409`; read the node again.

### Why a node gets no instance yet

In this order:

1. The node or its `compute` is `ineligible`: you set it (`from: node`, `from: role`). Undo it with `torngat node
   eligible`.
2. `compute` is not `ready` (`from: health`):
   - `starting`: the node has not reported its compute side, or not taken the role yet. A node given `compute` takes
     it within seconds once connected. A node of an earlier release reports nothing and never takes new work: update it.
   - `error`: see the reason ([below](#a-node-without-hardware-acceleration)).
   - `removing`: give the role back (`torngat node set-roles`), or let the removal end.
   - `unknown`: the node is offline ([above](#a-node-that-is-offline)), runs a later release, or the record of its
     removal cannot be read (see the controller's log).
3. The node is not `active` (it joined and has not connected yet), or the controller has not heard from it for 10
   seconds (after a minute it shows `offline`).
4. The scheduler places nothing at all for now ([A paused scheduler](#a-paused-scheduler)).

Nothing of this is written: the role becomes `eligible` by itself once it is `ready`.

### A paused scheduler

The controller that leads places the new instances. `torngat node get <node>` on the node of that controller
(`torngat member list` shows which one leads) shows what its scheduler says of itself in `status.scheduler`:

- `{"state": "placing"}`: it places.
- `{"state": "paused", "reason": "waiting_for_nodes", "since": ...}`: it does not know yet which nodes are up, and
  waits until it does before it places anything. The `controller` role stays as it was. There are two causes:
  - It has just started to lead (after a restart or a change of leader), or its programs lost touch for a moment. It
    waits until it has heard every `active` node that takes instances, for 20 seconds at most: placing at once would put
    every new instance on the first nodes that come back. This ends by itself. A node that is down while its record
    still says `active` and its `compute` `ready` makes every such wait last the whole 20 seconds.
  - The serving program on that controller may be missing the nodes' heartbeats, because the controller program does not
    answer it in time. `since` is then when the scheduler stopped getting them, or when it started to lead, if it was still
    waiting then. This lasts as long as the trouble does. If the state stays longer than a minute, look at the logs of both
    on that controller: `journalctl -u torngat-controller -u torngat-controller-serve`.
- `{"state": "paused", "reason": "store_unanswered", "since": ...}`: its store answers it nothing in time (its disk is
  stalled or very slow, or the other controllers are slow to answer), so it cannot tell what is already placed, and
  places nothing until the store answers. The `controller` role of that node shows `error` with the same reason. The
  controller's log says so when it starts, then each minute, and when it places again. Check the disks and the
  network of the controllers, as for an API that answers `503`
  ([Troubleshooting](troubleshooting.md)).
- `{"state": "paused", "reason": "scheduler_not_running", "since": ...}`: the controller's scheduling program
  (`torngat-controller-schedule.service`) has not run for more than 5 seconds. Nothing is placed, no operation is
  completed and no node is called offline until it runs; everything that runs goes on running. The `controller` role
  of that node shows `error` with the same reason. The program is started again by itself, every 2 seconds, and the
  lead does not move to another controller for it: `journalctl -u torngat-controller-schedule` on that controller says
  why it does not stay up. The log of `torngat-controller` there says once a minute that no scheduling program runs.

The scheduler tells this to the controller program. While that program does not answer, the node is shown without
`status.scheduler`.

The field is the leading controller's word about itself, kept in its memory: it is only on that controller's own node,
only in the answers of that controller (another controller's answer, or a standby's, never has it), and it is never
stored. When the store cannot be read at all, the API answers `503` and the field cannot be read: the `503` is the
signal then. When the store has just stopped answering, the field can still say `placing` for up to about 20 seconds
(the scheduler's pass under way ends after the time it gives a write and a read, and the next one finds the store
silent after the time it gives a read). Operations of instances that reached their state (an instance that
runs, or stopped) are completed by the same scheduler: while it is paused for its store, they wait too; while it waits
for its nodes, they do not.

### A node without hardware acceleration

`compute` can be given to a machine without hardware acceleration for virtual machines (no `/dev/kvm`: turned off in
its firmware, or a virtual machine without nested virtualization); the grant is accepted. Once its node reports, the
role shows `error` with the reason `no_acceleration` (`error: hardware acceleration not found`), and `compute:
ineligible (error)`: nothing new is placed there. Turn it on in the firmware and restart the node: its next report
has no error, and the role becomes `ready`.

### Take compute away from a node

```
torngat node set-roles n2 storage                    # compute taken away: removal 1 of compute opens
torngat node removals                                # what still holds the node
torngat node force-remove n2 compute --wait 30m      # stop what is left, in 30 minutes
torngat node cancel-force-remove n2                       # changed your mind before it started
torngat node set-roles n2 compute,storage            # give it back: the removal is cancelled
```

Taking `compute` away opens a removal of compute on the node (except on a node still `joining`, where the role just
goes), in the same write as the roles: it has a number (1, then
one more for each removal of that node), and `torngat node get` and `torngat node removals` show it with the instances
that still hold the node (`org/project/name`, and whether each has a disk on the node).

- **Nothing is stopped by the removal itself.** Running instances keep running on the node. An instance that its
  customer stops (`torngat instance stop`; for one of `system`, you) is taken off the node once the node reports it stopped; one without disks on the node
  can then be started elsewhere, and one with a volume on the node stays `stopped` with the message `its disks are
  kept; it starts again when the node is back`. The node starts no instance while `compute` is away (see below).
- **An instance that is deleted** and that the node never started (placed there while `compute` was away, or one that
  failed to start) is taken off the node once the node reports it keeps no instance, so its delete finishes. No
  other instance is released that way.
- **After 60 minutes** a removal with instances left shows `failed`. That is a display: nothing happens because of
  it, and the removal still ends `done` as soon as the last instance is gone and the node reports it has nothing left.
- **To end it while instances run**, force it: `torngat node force-remove <node> compute`. It shows the removal and,
  for each instance, what the force will do to it, and asks you to type the node's name (`--confirm <node>` to give
  it on the command line). The force is due 60 minutes after you ask, or after `--wait` (`0`, `90s`, `30m`, `2h`; at
  most `24h`; `0` is at once). Until it starts you can ask it again with another wait (counted from the new request)
  or cancel it (`torngat node cancel-force-remove <node>`): the removal goes on as a normal one. Once it has started,
  nothing changes it. The API is `POST /v1/platform/nodes/{node}:forceRemoveRole` with
  `{"role": "compute", "number": N, "wait_seconds": S}` and `POST /v1/platform/nodes/{node}:cancelForceRemoveRole` with
  `{"role": "compute", "number": N}`.
- **When the force is due**, the leading controller records that it started, once, and tells the node. The node gives
  every guest 120 seconds to shut down, then stops what is left ([below](#what-a-node-runs-from-its-roles)), and
  reports when nothing is left. Only then are its instances taken off it: an instance with no disk on the node is
  started on another node with `compute`, with the message `stopped by the operator: its node was taken out of
  service`; one with a volume on the node stays `pending`, with `... its disks are kept; it starts again when the
  node is back`, and starts there again once you give the node `compute`. The removal then ends `forced`. No disk,
  volume, pool or key is deleted or changed; disks on the node stay there, and keep the node's storage busy, until
  the customer deletes the instance or its volumes (those of `system`, you).
- **A node that does not report** (off, unreachable) keeps its instances: nothing is taken off a node that has not
  said it stopped them. Bring it back, or [remove the node](#remove-a-node) once it is gone for good.
- **Giving `compute` back** cancels a removal that has no force, in the same write. It is refused while a force
  waits (`cancel the force first`) and once the force has started (`the removal cannot be cancelled`): give it back
  once the removal is over.
- The controller logs every step with the fingerprint of the administrator's key that asked it (`by`), or, for a
  person, what they are called and the uid of their identity provider.
- A removal record that this release cannot read (damaged, or written by a newer release) decides nothing: no role
  change, no force, no node removal. `torngat node removals` shows `cannot be read` in its `SINCE` column and the
  error under the table (the API gives the time `1970-01-01T00:00:00Z` there, with the error in `error`). Update the
  controllers; if it lasts, [restore](backup.md#restore) a backup.
- Removing a node deletes its last removal record of `compute` with it: what its past removals were is then only in
  the controller's log.

### What a node runs from its roles

The controller tells each node its roles, and the node keeps them in `/var/lib/torngat/roles.json` (readable by root
only). It runs the instance side of the node, the virtual machines, their network (the bridge, DHCP, the metadata
service) and their consoles, when the roles it keeps hold `compute`, or while it still has instances of its own (an
instance is the node's from its first start until it is no longer assigned to it and stopped, and its state on the
node, `/var/lib/private/torngat-vm/<uid>`, is removed; a stopped instance still assigned is still the node's). If the
node cannot read that state, it counts as having instances and keeps the instance side; with roles that lack
`compute` it then starts none, as below. **No instance is ever left without the instance side.** A node with neither
manages no instance, and a console of an instance there fails (the node's log says `this node does not have the
compute role`). When a node stops running the instance side (its last instance gone), it first empties the DHCP leases
and the metadata files, so that no instance's data (user data included) stays there. If a table cannot be emptied,
the log says `the instance network's tables cannot be emptied`: the node keeps the instance side, starts no instance,
and tries again at each pass. While the node runs without the instance side, `torngatd` also empties any table it
finds, tried again every 10 seconds until it succeeds (the log says `the instance network's tables cannot be emptied:
tried again`, then `the instance network's tables are emptied`). Until a write succeeds, or the node restarts (`/run`
is emptied at boot), that table keeps the last instance's data, readable by root and the metadata service only. The
bridge and the DHCP and metadata processes (`torngat-dhcp`, `torngat-meta`) keep running, serving nothing, until the
node restarts (a metadata process that an earlier run of `torngatd` started is stopped). The rest of the node works whatever its roles: storage pools, volumes and their keys, image imports,
its certificate, its connection to the controllers and, on a controller or standby, its copy of the store.

- **A node that joins** keeps no roles yet, so it runs no instance side until it is told it has `compute`.
- **When `compute` is given**, the node keeps its new roles, then its `torngatd` starts its agent again in the same
  process (the log says `whether the node runs its guest paths changed: the agent starts again`). It takes a few
  seconds; on a controller the controller's own services keep running. A change of the other roles is kept and starts
  nothing again.
- **When `compute` is taken away**, nothing stops unless you force the removal
  ([Take compute away from a node](#take-compute-away-from-a-node)). If instances remain on the node it keeps the
  instance side: running instances keep running, reported, and can be stopped and deleted. Its log says `compute removed but N instances
  remain: kept until they are removed`. Meanwhile it **starts no instance**: not one placed on it since, not a stopped
  one you turn on again, not one whose process ended; each shows `failed` with the message `not started: this node's
  compute role is being removed`. Delete or move them; once the last one is gone the agent starts again without the
  instance side. Give `compute` back instead, and the node starts them again. An instance that is still assigned to
  the node but never started there keeps that `failed` status once the node runs without the instance side: delete
  it or move it.
- **A forced removal of `compute`** reaches a node with its roles, in `roles.json` (`"removals"`), once the force
  has started (its wait is over and the leading controller recorded the start). A node told one, once it has written
  those roles to `roles.json` (roles it cannot write start nothing), asks every guest on it to shut down, all at
  once, and gives them 120 seconds; then it stops every `torngat-vm-*` unit and `torngat-vms.slice`, through
  systemd, whatever its own list of instances says and whether or not it runs the instance side; then it checks
  that the kernel lists no process left in the slice, read where systemd says the slice is. Image imports and volume
  fills run in `torngat-images.slice` and go on. The stop also ends the short units that make a new instance's
  files or remove a deleted one's (`torngat-vm-init-*`, `torngat-vm-forget-*`): what they did not finish is done
  again, at the instance's next start or at a later pass. The sweep removes nothing itself: disks, volumes, pools
  and keys are not touched, and an instance's state on the node stays until the instance leaves the node. Its log
  says `the removal of compute is forced: every guest is asked to shut down` once each time it is told, then `no
  process is left in the VM slice: swept`, or what it found (processes left, or a slice it cannot read) followed by
  `swept again later`, logged again only when that changes. It tries again after 10 seconds, then waits twice as
  long each time, up to 5 minutes. It does this again at once each time it is told the removal forced anew, and
  when `torngatd` starts again with it kept. A process started in the slice by hand is stopped with it; one started
  outside the slice is not.
- **After a restart** the node decides again from the roles it keeps and the instances it has: a node with instances
  of its own starts them again when it keeps `compute`, or has no `roles.json` at all (one updated before its
  controllers: the "starts none" rule above does not apply to it). It does not when its kept roles lack `compute`
  (above), or when `roles.json` exists but cannot be read or is damaged: then it keeps managing the instances that run
  but starts none until a controller tells it its roles again, which replaces the file. Its log says `the node's roles
  kept here cannot be used` (or `cannot be read`).
- **The ready marker** (what confirms a new host version) is written at the agent's first complete comparison. An
  agent that starts again for its roles does so before writing it; one that starts again because its last instance
  is gone has written it already. Either way the agent started again writes it again at its own first comparison.
- **The first controller** keeps the roles chosen at `torngatd init` from the start.
- A node whose controllers are of an earlier version is told no roles and keeps the ones it has; with none kept its
  log says `this controller sends no roles: update the controllers`. Update the controllers before the nodes
  ([changes](changes.md#a-node-runs-instances-only-with-compute-breaking)).

`torngat node get` shows what the node reports of its instance side in `status.compute`, sent again as soon as it
changes. It is the node's word, checked for its form only. One that decodes but fails the check is not stored (the
rest of the node's status is), and the controller's log says `compute report not accepted: dropped` with the node's
name. A status that does not decode at all (a wrong type, for example) is still refused whole, as a malformed node
status:

| Field | Meaning |
|---|---|
| `state` | `active`: its roles hold `compute`. `held`: they do not, and it keeps the instance side (instances of its own remain, it cannot tell, or it could not empty its tables yet). `off`: no instance side and no instance. A state a later release adds shows as `unknown` |
| `instances` | how many instances it keeps state of; absent when it cannot tell |
| `removal` | the number of the removal of `compute` in the roles it keeps |
| `swept` | that removal is forced, and the node found no process left in `torngat-vms.slice` after stopping it |
| `unfinished` | `units`: processes are left in the slice, or it cannot read them (tried again); `state`: it cannot tell how many instances it keeps; `tables`: the instance network's tables cannot be emptied (tried again). A later release may add others |
| `error` | why the node cannot run instances although its roles hold `compute`: `no_acceleration`, the machine has no hardware acceleration (`/dev/kvm`). The role shows `error` and takes no instance until it is gone. A later release may add others |

A node of an earlier release sends no `status.compute`. After a [restore](backup.md) or a recovery of the store,
every node's report is dropped until the node reports again.

## The programs of a node

Every node runs `torngatd.service`, the node's **agent** (`torngatd run`, as root): it holds the node's identity, its
connection to the controllers, its instances, storage and networks, and host updates. On a node that holds a copy of
the controllers' store (a controller or a standby controller), the agent also starts the **controller program**,
`torngat-controller.service` (`torngatd controller`), as the user `torngat-controller`, never root: it holds the
store, the cluster's CA key and platform key, and the member key. Its files are in `/var/lib/torngat-controller`; the
agent never opens them. With it runs the **serving program**, `torngat-controller-serve.service` (`torngatd serve`), as
the user `torngat-serving`: it serves the control and the join endpoints, which nodes connect to, keeps the key of their
certificate in `/var/lib/torngat-controller-serve`, and holds none of the cluster's keys. It reaches the store
only by asking the controller program on the same machine. The third is the **scheduling program**,
`torngat-controller-schedule.service` (`torngatd schedule`), as the user `torngat-scheduling`: on the controller that
leads it places instances and does the other periodic work on resources. It has no files, no keys and no network, and
is started, stopped and restarted with the other two; its log is `journalctl -u torngat-controller-schedule`. The fourth
is the **customers' program**, `torngat-controller-tenant.service` (`torngatd tenant`), as the user `torngat-tenant`,
with its files in `/var/lib/torngat-controller-tenant`: it answers the customers' API, keeps the key of its certificate and the image
uploads of projects there, and holds no connection to a node: a console goes through the serving program. It stops and
restarts with the controller program. The fifth is the **operators' program**, `torngat-controller-platform.service`
(`torngatd platform`), as the user `torngat-platform`, with its files in `/var/lib/torngat-controller-platform`: it answers
the operators' API, keeps the key of its certificate and the uploads of platform images and of the projects of `system` there, and
like the customers' program holds no connection to a node. The extension of a release also has the **formula program**,
which runs twice: `torngat-formulas.service`, as the user `torngat-formulas`, checks and runs the formulas of customers'
custom constraints, and `torngat-formulas-conditions.service`, as the user `torngat-formulas-conditions`, judges the conditions of roles
and deny rules. While the first does not run on a controller, customers with such limits get
`503` there for what these are on; without the second, so does whoever a condition could let in or hold back. Neither has files or a network. They start and stop with the controller program too; do not
enable or start them yourself. Their logs are `journalctl -u torngat-formulas` and `journalctl -u
torngat-formulas-conditions`.

The **web program**, `torngat-web.service` (`torngatd web`), as the user `torngat-web`, gives browsers the pages of the web
interface. It is inactive until you wrote [the names](install.md#browsers). It starts and stops with
the controller program, and its log is `journalctl -u torngat-web`.

- Start a node with `systemctl start torngatd`: the agent starts the controller program when the node holds a copy of
  the store, and that starts the other four. Do not enable or start `torngat-controller`,
  `torngat-controller-serve`, `torngat-controller-schedule`, `torngat-controller-platform` or `torngat-controller-tenant` yourself.
- The serving program stops and restarts with the controller program. Restarted alone (`systemctl restart
  torngat-controller-serve`), it costs a few seconds without the endpoints on that controller, closes the open consoles, and does not
  change which controller leads; both APIs go on. While it does not run on the controller that leads, no node
  reaches the cluster, and nothing is handed to another controller by itself: look at its log, or stop `torngatd` and
  `torngat-controller` there for another controller to lead.
- The scheduling program, too, stops and restarts with the controller program. Restarted alone (`systemctl restart
  torngat-controller-schedule`), it costs a few seconds in which nothing new is placed and no delete finishes; the API
  answers on, and no other controller takes the lead. While it does not run on the controller that leads,
  `status.scheduler` of that node shows `scheduler_not_running` ([A paused scheduler](#a-paused-scheduler)). If it was
  stopped by hand, that same restart brings it back: the one case in which you start it yourself, and only while the
  controller program runs.
- The customers' program, too, stops and restarts with the controller program. Restarted alone (`systemctl restart
  torngat-controller-tenant`), it costs a few seconds without the customers' API on that controller and closes the open
  consoles; nodes, instances and the operators' API go on. While it does not run on the controller that leads, the cluster
  has no customers' API, and no other controller takes the lead for it: see
  [A controller without the customers' API](#a-controller-without-the-customers-api).
- The operators' program, too, stops and restarts with the controller program. Restarted alone (`systemctl restart
  torngat-controller-platform`), it costs a few seconds without the operators' API on that controller and closes the open
  consoles of `system`'s instances; nodes, instances and the customers' API go on. While it does not run on the controller that leads,
  commands for the platform fail (`torngat node list`, say), no status shows it, and no other controller takes the lead
  for it: look at its log on that controller (`journalctl -u torngat-controller-platform`).
- Restart the controller program alone with `systemctl restart torngat-controller`, only while the agent runs, never
  while it is masked (a procedure below has the controller stopped on purpose). Restarting `torngatd` does not
  restart it. The API and the endpoints of that controller refuse connections for a few seconds meanwhile; a request
  sent just before is normally answered. What can still be cut, without an answer:
  - a request that takes longer than a second, or less for one sent on an open connection after the stop began: if it
    was a change, it may have been made (the CLI says so), so read before you send it again;
  - a request on a slow connection, whose TLS handshake takes more than half a second after the stop;
  - a connection beyond the number that may be opening at once (256 on each API address and on the join endpoint);
  - a request sent on an idle connection just as the controller closes it;
  - a join through a controller that does not lead, whose connection was not taken yet: run the same command again.
- Before a command that works on the store with the controller stopped (`member reset`, `recover-store`, `restore` in
  place, `new-recovery-code`, `set-admin-key`, `set-controller`), mask the agent, then stop both:
  `systemctl mask --runtime torngatd`, then `systemctl stop torngatd torngat-controller`. The mask keeps anything from
  starting the agent while you work (an [extension install](install.md) restarts it; a masked agent is left stopped,
  and the install says so). Only the agent starts `torngat-controller`: masking the agent is enough. When you are done,
  `systemctl unmask --runtime torngatd`, then `systemctl start torngatd`; a start before the unmask is refused. A
  reboot unmasks it too (the mask is in `/run`). Use `--runtime`: a mask without it is kept in `/etc` and holds the
  agent stopped after every reboot too. Run those commands, and `init`, as root: each does its work in
  `/var/lib/torngat-controller` as the user `torngat-controller` by itself.
- A forgotten unmask leaves the node without its agent until you unmask and start it, or until it reboots.
  `torngat node list` does not show it: the node keeps its phase and the versions it last reported, and only its
  certificate's `WARNING` appears, when expiry is near. On the node, `systemctl show -P LoadState torngatd` prints
  `masked`.
- Logs: `journalctl -u torngatd -u torngat-controller -u torngat-controller-serve -u torngat-controller-schedule
  -u torngat-controller-platform -u torngat-controller-tenant`.
- When the node's membership ends, the agent stops the five programs and has the directories of the four that have one
  emptied, each as its own user: first `/var/lib/torngat-controller` by `torngat-controller-wipe.service`, then, only if that succeeded,
  `/var/lib/torngat-controller-serve` by `torngat-controller-serve-wipe.service` (the key and certificate of
  the endpoints), then `/var/lib/torngat-controller-platform` by `torngat-controller-platform-wipe.service`, if it is there
  (the operators' API's key and certificate, and the uploads of platform images not yet imported), then, if it is there, `/var/lib/torngat-controller-tenant`
  by `torngat-controller-tenant-wipe.service` (the customers' API's key and certificate, and the uploads of projects' images). A wipe cut short or failed is tried again every minute,
  and at the agent's next start. Do not start any of these units yourself: on a controller or a standby controller it stops
  the programs and is then refused, and nothing starts them again by itself. To bring them back, run `systemctl
  restart torngatd`: at its start the agent starts the controller program, and with it the other four. (During a
  `torngatd restore` in place that was cut short, `torngat-controller-serve-wipe.service` is not refused: it deletes
  the server key, which is made again.) The controller program keeps its own copy of the
  membership in `/var/lib/torngat-controller/member/membership.json`; the directories are emptied only once that copy
  records why the membership ended (the store removed it, the leading controller refused it as removed, or a
  recovered controller was answered). A membership that ended otherwise (no controller reachable: after
  `recover-store` on another controller, or on a node whose copy of the store cannot start) stays until you run
  `torngatd member reset` on the node ([troubleshooting](troubleshooting.md)).
- When the agent is stopped or restarting, the controller program runs on from its copy of the membership.

## Standby controllers

The controllers keep the cluster's state in a store that their members copy. `torngatd init` makes the first node
its first member: a controller, member 1, at the address given with `--peer-address`. `torngat node get <first
node>` shows it in `status.member`, with its `address`. The role `standby-controller` makes another node a member that never votes nor leads:

```sh
torngat node set-roles n2 compute,standby-controller                       # address: see below
torngat node set-roles n2 compute,standby-controller --peer-address 10.0.0.2  # port 7445 by default
torngat node get n2                                                         # status.member
torngat node set-roles n2 compute                                           # takes it away
```

What happens then, by itself, within seconds once the node is connected:

1. The controller tells the node that it is a member, with the controller's identity and peer address.
2. The node makes a key of its own for its membership (its member key,
   `/var/lib/torngat-controller/member/peer-<number>.key`, one for each membership, removed when it ends), asks the controller for a member certificate for that key (the controller then accepts no other key for
   this membership; valid 30 days, renewed after 20), makes an empty copy of the store, and restarts `torngatd` once (its instances keep running: they are units of their own). From then on
   it listens on its peer address.
3. The controller adds it to the store's group as a member without a vote: the node receives a copy of the whole
   store, then every change. Its membership is `learner`, then `ready` once it has caught up.

The standby keeps its copy up to date. It also answers the operators' API, on the same ports as a controller (8444, and 8081
on the node itself; not the customers', 8443), once the controller that leads gave it a certificate for it. It asks for one as soon as its
membership is `learner` (within about 5 seconds), so it answers the API a few seconds after it joined. It
answers `torngat version` itself and sends every other request to the controller that leads (`307`; the client
follows), or answers `503` with `Retry-After` when it knows of none or does not yet hold the administrator
keys. It never does the work itself, never takes part in a vote, and runs no control or join endpoint: the nodes
still use the controllers. Its certificate for the operators' API is renewed by the controller that leads,
as its member certificate is. Under a controller of an earlier release it answers no API, and the log of its operators'
program says so once a minute (`the leader is of an earlier release: this member serves no operators' API until the
leader is updated`):
update the controllers (see [Updates and changes](changes.md#standbys-answer-the-api)).

Taking the role away removes it: the controller takes the member out of the store's group (also when the node is
off or unreachable), its membership becomes `removed` and stays so, and the node, when it hears of it, stops its copy,
deletes it, its member certificate and its member key, and restarts `torngatd` once, as a plain node. Its connections to the other members are
refused from then on. Giving it the role again makes it a new member, with a new number, once the node has
reported its old copy cleared (see [A removal waits for its node](#a-removal-waits-for-its-node)).

### Network

Members reach each other on their peer address, TCP port 7445 by default, in both directions: the controller connects
to the standby to send it the store, and the standby to the controller. Allow that port between the members' peer
addresses, and only there: a member takes a connection only from another member's address (a controller also from
the address of a former member, which it then refuses as removed: that is how a member removed while it was stopped
learns it). The connection is TLS
1.3 between member certificates; nothing else may use it.

A member listens on its recorded peer address only, and connects from it, so that address must be one of the node's
own addresses. Behind address translation or a proxy, the address the controller sees is not the node's: give the
node's own address with `--peer-address` (see below).

If the recorded address is not one of the node's own, the node cannot listen there: its log says `cannot listen on
the peer address (it must be one of this node's own addresses): tried again in 10 s`, every 10 seconds, and the
controller cannot send it the store (its membership stays `learner`). To correct it, take the role away, then give it
back with the right address (`torngat node set-roles <node> <roles> --peer-address <ip>`): the node becomes a new
member at that address. While the membership is still `adding` and the node has no copy of the data yet, the address
can also be corrected in place; the node then restarts `torngatd` once to listen there. A node that already holds data
keeps its address and logs that it was told of another one.

### See the members

`torngat node get <node>` shows a node's membership in `status.member`, and `torngat node list` every node's. The
controller's log says each step (`member record moved`, `changing the store's Raft membership`); the standby's says
when it became a member, and its peer listener's address.

`torngat member list` shows every member with its health, as the controller that leads the store sees it:

```sh
torngat member list
ID  NODE  KIND        STATE  PEER ADDRESS   RAFT     BEHIND  LAST CONTACT
1   n1    controller  voter  10.0.0.1:7445  leader   0       -
2   n2    non_voting  ready  10.0.0.2:7445  learner  0       0.1s
```

| Column | Meaning |
|---|---|
| `ID`, `NODE`, `KIND`, `STATE`, `PEER ADDRESS` | its membership, as in `status.member`; a `removed` membership is listed only while its removal waits for its node (see [A removal waits for its node](#a-removal-waits-for-its-node)) |
| `RAFT` | `leader`, `voter`, `learner` (a standby that receives the store), or `not in raft` (being added, or taken out) |
| `BEHIND` | how many changes of the store it has not confirmed yet: the leader's last change minus the last one the member confirmed |
| `LAST CONTACT` | how long ago it last answered the leader (`-`: not since the leader took over) |

Only the leader knows the last three columns: when the controller that answers is not the leader, they are empty
and the command says so. The expiry of member certificates is not shown (the controller does not keep it); a
standby's log says when it renews its certificate. Only the administrator can see the list (`GET
/v1/platform/members`, `-o json` for the full answer).

### When a member was away

A standby that was off or cut off catches up by itself when it is back: the controller sends it what it missed, or a
whole new copy. Its member certificate is renewed when it is due, by the controller that leads, over the standby's
connection to it; one that expired while the standby was away (30 days) is not used: the standby asks the controller
for a new one when it starts, for the same member key (the controller refuses any other). That needs its
node certificate: if that expired too (a year), give the node a new one first with a renewal token
(see [A node whose certificate has expired](#a-node-whose-certificate-has-expired)). If its role was taken away
meanwhile, it is told to leave when it reconnects, and does. A standby drops its copy only when its own cluster tells it
to: when it leaves there, or when that cluster gives it a new number (its role taken away and given back), and an older
number of the same cluster is ignored. Anything another cluster tells it (after a restore, for example) is refused and
logged, and its copy is kept.

A standby whose copy of the store is lost (its disk replaced, `/var/lib/torngat-controller/store` deleted) does not start its
copy again: it runs on as a plain node (its instances and the rest of its work go on) and says so in its log every 30
seconds. To repair it, [renew it](#give-a-standby-a-fresh-copy) from the controller. The same applies to a standby
whose copy cannot start for another reason that its log names, as long as the cluster it belongs to is the one the
controller runs.

After a [restore](backup.md#restore), the standbys of the old cluster hold a copy of a cluster that no longer runs,
and what the restored cluster tells them is refused. The restore keeps the role only on those you name
(`--keep-standby`), and the restored controller makes each a member again with a new number; it prints them all:
[clear the copy](#clear-a-standbys-copy) of each kept one, and it joins the restored cluster.

A controller that was off or cut off catches up by itself in the same way. A controller added while it was away is
one it has never heard of: it takes that controller's changes only once its copy of the store holds it. When a
controller it knows leads, nothing is needed. When the new controller leads, the returning controller (or standby)
asks the controllers it knows which controller leads, every 10 seconds, and takes the one that more than half of them
name, itself counted when it votes; it then catches up from that leader. If too few of the controllers it knows are
still there to name a leader, see [A controller that was away too long](#a-controller-that-was-away-too-long).

### A controller that was away too long

A controller or a standby that was away while controllers were added and others removed may no longer know enough of
the current controllers to catch up by itself. It needs more than half of the controllers it knew when it left to be
up, still controllers, and to name the same leader. In a cluster of three controllers, one controller replaced while
it was away is enough to stop it: of the three it knows, only one is left to answer, and one of three is not more than
half. This is on purpose: a single controller never decides alone which leader a returning member takes.

After a minute without a leader, its node shows it: the `controller` (or `standby-controller`) role's health is
`error`, reason `cannot_catch_up` (`torngat node get <node>`, in `status.roles`; the node's own report is in
`status.member_fault`), since the controller last stored a change of it (a restart of the node's agent or controller
program can move that time to its next report). A node still joining never shows it: until the cluster has added its
member, the role stays `starting` and the log says nothing of this, however long the join takes. Once added, its
minute without a leader counts from then. This is the node's own word and nothing acts on it; it clears once the
member catches up, or within about half a minute once its controller program stops reporting. After all its voters
were down for more than a minute, a member may still show `cannot_catch_up` for up to about 11 seconds once a leader
is back (until its next check, every 10 seconds, plus the second its report takes), then it clears. A node that cannot
reach any controller cannot report it: it shows `offline` and its role `unknown` (`node_offline`), with its last
health under `last` ([A node that is offline](#a-node-that-is-offline)); its log and `torngat member list` are what
you have. Its log says which case it is in, once a minute, with how many controllers it knows (`known`), asked
(`asked`) and answered (`answered`); the role's health is the same for the three error cases below. Meanwhile `torngat
member list`, on the leader, shows it far `BEHIND`, with a `LAST CONTACT` that keeps growing. Before acting on one of
the error lines, first check that more than half of the controllers are up and have a leader (`torngat member list`
answers); during a loss of majority do nothing to this member.

- At error: `no leader a majority of the controllers this member knows name could be taken: it cannot catch up by
  itself; see the admin guide, 'A controller that was away too long'`. Some of the controllers it knows name a
  leader, but too few of them to take it; or more than half of them name one, and this member's own records refuse
  it (its record there is for another node or key, or ended). In that second case, check that leader's record with
  `torngat member list` on the leader. If some of the controllers it knows are only down for now, start them again:
  it catches up by itself once more than half of them are back, and the line stops. If they were replaced, repair
  it by hand (below).
- At error: `no controller this member knows gave an answer it can use: it cannot catch up by itself; check the
  network to the controllers it knows first, then see the admin guide, 'A controller that was away too long'`. None
  of the controllers it knows answered, or none answered in a way it can use. Check the network first: from this
  node, the peer addresses (port 7445) of the controllers it knew. If they are reachable and simply gone (all of
  them replaced while it was away), repair it by hand (below).
- At error: `this member has no controller it knows that it can ask, or cannot read its records: it cannot catch
  up by itself; see the admin guide, 'A controller that was away too long'`. Its copy of the store names no other
  controller it could ask, or a record in it cannot be read. Repair it by hand (below).
- At warn: `the controllers this member reaches have no leader`. The controllers it reaches answered, and none of
  them has a leader: the cluster itself has none now (it lost its majority), or the only ones it reaches have none,
  and there is nothing to catch up to. Check that the other controllers are up and that they reach each other. Do
  not repair this member, and never run `torngatd member reset` while the cluster has lost its majority: it would
  drop a copy the cluster may need.
- At error: `a member's term is too far from this one's: if this member was away for long, take its role away
  and give it back`, in the leader's log (naming the member that was away) and, for a controller
  that votes, in the log of the member that was away too (a standby never votes, so only the
  leader's log has it). This member's term is more than a million behind the
  cluster's (while it was away, the cluster held more than about a million elections: days of elections that kept
  failing), so it refuses what the leader sends and cannot catch up (its log also has `peer call refused` at warn,
  with `a vote too far above this replica's term`). Check first that more than half of the controllers are up and
  have a leader, then repair it by hand (below).

To repair it by hand:

1. Take its role away: `torngat node set-roles <node> <its other roles>` (or `none`), without `controller` or
   `standby-controller` (see [Removing a controller](#removing-a-controller)). The controllers that remain must
   still be a majority.
2. Wait until `torngat member list` no longer lists it. If one of the controllers it knows is still up, it learns
   there that its membership is over and leaves by itself. If none is, run `torngatd member reset` on that node.
3. Give the role back. It joins again as a new member, with a fresh copy of the store.

### A controller without the customers' API

`torngat node get <node>` shows the `controller` role in `error` with the reason `customers_api_not_running` when the
customers' program (`torngat-controller-tenant`) of that controller has not served for 30 seconds. Every controller
shows it, the one that leads and the others: while the one that leads shows it, the cluster has no customers' API; on
another one, there will be none once it leads. The operators' API, the nodes and all instances go on, and **no other
controller takes the lead for it**.

A restart or an update of the program is shorter than that and is not shown. The state ends by itself once the program
has served for 5 seconds, so a program that ends each time within 5 seconds of serving stays shown.

1. On the node, read why: `systemctl status torngat-controller-tenant` and `journalctl -u torngat-controller-tenant`.
   - It is inactive because a start condition was not met, and the log of `torngat-controller` says that the user
     `torngat-tenant` is missing: the node's host image lacks it; [install this release's](changes.md#updating-a-nodes-operating-system).
     (With a host image from before that user, the controller program itself does not start:
     [Troubleshooting](troubleshooting.md).)
   - It is started again every 2 seconds: its log says why, most often a port that is taken or a damaged certificate
     file ([Troubleshooting](troubleshooting.md)).
   - It was stopped by hand: it is inactive, not failed, and nothing starts it again. `systemctl restart
     torngat-controller-tenant`, only while `torngat-controller` runs.
2. If you cannot repair it now and this controller leads, let another one lead. You need at least three controllers, all up:
   with fewer, stopping this one stops the store and both APIs of the whole cluster.
   First look at the others with `torngat node get`: they should not show the same reason. Then, on this node:
   `systemctl stop torngatd torngat-controller`. Another controller leads within seconds, and its customers' API
   answers. Instances on this node go on, but it gets no orders and is shown offline until you start it again with
   `systemctl start torngatd`, and until then a cluster of three controllers stands no loss of another one.

What it cannot see: a program whose listeners are open and that does not answer, or a firewall in front of it; or one
that serves for more than 5 seconds each time before it ends again. For that, ask the customers' API from outside.
And it is the node's own word: a program that an attacker has taken over can say that it serves.

### A removal waits for its node

When a membership ends (the role taken away, a renewal, a restore), the controller's own part is quick: the member
is taken out of the store's group and its membership becomes `removed`. The node then has to empty what it holds of
it (its copy of the store, its member keys and, for a controller, the cluster CA's key and the platform key) and say
so: it reports, in `status.membership`, the membership it holds, one it is still clearing (with why), or one it
cleared. The controller that leads takes the node's word for its own node only, and once the node reports that
membership (or a later one of the same cluster) cleared, with nothing else held, it records the removal as over. A
membership whose node never made a member key for it (it never joined) is over once the node reports holding
nothing.

Until then:

- The node is not made a member again: giving the role back is refused (`node ... was member N of the store,
  removed since ..., and has not reported that membership cleared`), and a renewal or a kept standby waits. A node
  is made a member only once every ended membership of it is over and it reports that it holds no membership
  (`torngat node set-roles` says which: no report, one held, one still clearing, or a part this release does not
  know).
- The node cannot be removed ([Remove a node](#remove-a-node)).
- `torngat member list` lists the membership after the current ones, with a line under the table: how long it has
  waited (`in progress`, then `failed` once it waits longer than ten minutes; `failed` still ends by itself when the node
  reports), what the node reports, and what its machine may still hold. `torngat node get <node>` shows the same
  in `status.role_removals`, and `torngat node removals` shows the removals of every node, a node deleted under an
  earlier release included. None of it is stored: it is worked out at each read.

Once a removal is over, `torngat node removals --ended` (or `torngat member list --removed`) shows how it ended
(`reported`: the node said so; `never joined`; `restore`: a restore ended it; `forced` or `forgotten`: an
administrator ended the wait, with the fingerprint of the key that did, or, for a person, what they are called and
the uid of their identity provider) and when.

A node that reports no membership at all runs an earlier release, or could not read its `node.json` (its log says
so): update it. A node that reports holding nothing has not reported that membership cleared: it does not end the
wait (a membership that ended under an earlier release is such a one, see
[changes](changes.md#a-node-is-made-a-member-again-only-once-it-cleared-its-old-membership)).

If a node never reports its removal cleared (it is off, or its copy cannot be wiped), run
[`torngatd member reset`](#clear-a-standbys-copy) on the node if you can: it clears what it holds, and the node then
reports it. A node that is gone for good, or a membership that ended before this release (which the node can never
report cleared: see
[changes](changes.md#a-node-is-made-a-member-again-only-once-it-cleared-its-old-membership)), needs the wait ended
from the controller (below).

Remove controllers' memberships before you count on a node being clear: a controller's machine may still hold the
cluster CA's key and the platform key until it reports its membership cleared.

### End a removal's wait from the controller

`torngat member remove <node>` (or `torngat node force-remove <node> <role>`, for one role) stops the cluster's wait
for a removed membership the node never reported cleared. It erases nothing on the node, and sends it nothing: it
only records that the wait ended, by your administrator key. It shows first what that machine may still hold, and
asks you to type the node's name:

```text
member 7 (n2): its node holds a membership
The cluster stops waiting for n2 (member 7). Nothing is erased on it. It may still hold a copy of the store, its
member keys, the cluster CA's key and the platform key. They are not revoked. Run `torngatd member reset` on that
machine, or wipe it.
Type the node's name (n2) to go on:
```

Use it only for a machine you will reset or wipe, or that is gone. If it was a controller, its copy of the cluster
CA's key and the platform key are not revoked: anyone who holds that machine's disk holds them. After it:

- the node can be [removed](#remove-a-node), and its removal is listed by `torngat node removals --ended`, with what
  its machine may still hold, until the node reports that membership cleared;
- the node can be given a member role again only once it reports that it holds no membership, in a report the
  controller received after the forget or the force (an earlier one may come from before the node joined): run
  [`torngatd member reset`](#clear-a-standbys-copy) on it first, or wipe it and join it again. A node that already
  holds nothing and stays connected does not report again by itself while nothing changes on it: run
  `systemctl restart torngatd` on it, or wait until it connects again (for example to a new leading controller).

It is refused while the controller still takes the member out of the store's group (`requested`: wait for it; a
controller whose removal waits for a majority of the voters that answer needs
[a recovery](backup.md#a-cluster-that-lost-most-of-its-controllers)), while the node holds a current membership (it
waits until that one ends), when nothing waits, and while the node's last report of its membership was stamped
more than 5 minutes ahead of the clock of the controller you ask (`status.membership_time` in `torngat node get`):
the controllers' clocks disagree. Correct the clock of the controller that is wrong (see that it runs NTP), then
either restart `torngatd` on the node so that it reports again and run the command again, or, for a node that cannot
report (it is off), run the command again with `--drop-report-time`, which clears that time first: the node is then
made a member again only once it has reported again (also if the command is still refused after the clear, or fails:
run it again). The flag clears only a time more than 5 minutes ahead; otherwise it changes nothing. Waiting until the controller's clock is within 5 minutes of the
time the error shows works too. For `compute`, see [Take compute away from a node](#take-compute-away-from-a-node):
its force has a wait and `--drop-report-time` does not apply to it.

### A controller that is lost for good

A controller whose machine is gone keeps its node, and `torngat node delete` refuses that node while the cluster waits
for the machine to report its membership cleared, which it never will. To take it out of the way:

1. If the cluster lost its majority with it, do
   [a recovery](backup.md#a-cluster-that-lost-most-of-its-controllers) first. Otherwise take its role away
   ([Removing a controller](#removing-a-controller)) and wait until its membership is `removed`.
2. Run `torngat member remove <node>` ([above](#end-a-removals-wait-from-the-controller)). `torngat node removals`
   no longer lists it as waiting. The forget revokes nothing: the lost machine may still hold the cluster CA's key and
   the platform key, and anyone who holds its disk holds them (see
   [End a removal's wait from the controller](#end-a-removals-wait-from-the-controller)).
3. If nothing else holds the node, `torngat node delete <node>` now removes it.

What still holds the node after the forget is named in the refusal of `torngat node delete`. Instances that were on
the lost machine are one such thing: Torngat cannot stop them, and does not remove a node because it does not
answer, so the node and its instances stay listed until removing a lost node is supported (see
[Not there yet](#not-there-yet)). The refusal can also name storage pools, host networks, images being imported and
a removal of `compute` that is not over ([Remove a node](#remove-a-node)).

### Give a standby a fresh copy

To give a standby a fresh copy of the store inside the cluster (its copy is lost, damaged, or you want it started
anew), renew it from the controller; the node keeps running:

```sh
torngat member renew n2
torngat member list          # its old number goes, a new one comes, then `ready`
```

Its membership ends (`removing`, then `removed`); the node wipes its copy, restarts `torngatd` once (its instances
keep running) and reports its copy cleared; then, as the node still has the role `standby-controller`, the controller
makes it a member again under a new number, with the same checks as when the role is given (the node active,
enrolled, a peer address, its old membership over: see [A removal waits for its node](#a-removal-waits-for-its-node)),
and the node receives a whole new copy, then every change. A renewal of a node that is off waits until it is back. Refused for a node without the role, for a controller, while its membership is
already being removed (wait for it), for a node that does not report its membership (an earlier release: update
it first) or runs a newer release than the controllers (update them first), and for a node that could not be made a member again now (not active, not
enrolled, a key in a file while the cluster requires TPMs, no peer address): the message says why, and nothing changes.
Other changes of the node work during a renewal (its target host version, its other roles), except giving the role
`standby-controller` back after it was taken away: that is refused while the old membership is still being removed. If the node stops passing those
checks during the renewal, its membership ends and no new one is made until it passes them again: the controller's log
says why (`a node holds the role standby-controller but cannot become a member now`), and `torngat member list` no
longer lists it; fix the cause, or take the role away. To end a standby's membership for good, take its role away
instead.

### Clear a standby's copy

`torngatd member reset` is for a copy that belongs to another cluster (after a restore) or to a cluster that is gone.
Inside a running cluster, use [`torngat member renew`](#give-a-standby-a-fresh-copy) instead. Run as root on the
standby with `torngatd` stopped, it deletes the node's copy of the store, its member certificate and member key, the
keys and certificates its API and endpoints were served with, the image uploads it still holds, and the node's
membership in `/var/lib/torngat/node.json`:

```sh
systemctl mask --runtime torngatd
systemctl stop torngatd torngat-controller
torngatd member reset
systemctl unmask --runtime torngatd
systemctl start torngatd
```

It prints what it removed (`/var/lib/torngat-controller/store`, `/var/lib/torngat-controller/member` with the member key,
`/var/lib/torngat-controller/uploads` if an earlier release left one, `tls` and `uploads` in
`/var/lib/torngat-controller-serve`, `/var/lib/torngat-controller-platform` and `/var/lib/torngat-controller-tenant`, and the membership). If it is cut short or fails, run it
again: it finishes what is left. Nothing else is touched: the node's identity and key, its instances, volumes and pools stay as they are. On any node, it also deletes
the admin token files that an earlier version wrote, if there are any (`admin-token`, `admin-token.new`): on a node
that is not the controller they would be a live credential of a cluster that still takes that token. It is refused
while `torngatd` runs, and when there is nothing to clear.
Nothing can run it from another machine. Once `torngatd` starts again, the node reports the membership it cleared,
which ends a removal that waited for it ([A removal waits for its node](#a-removal-waits-for-its-node)).

On a controller of a cluster that a restore replaced (a former voter, or the old first controller), it shows the
cluster and member number it clears and asks you to type `yes`: on a controller that still serves its cluster, the
cluster loses it, and the store is gone if it was the only one; on the first controller the prompt adds that every
node dials it, so every node loses its controller. It then also deletes the cluster CA's key and the platform key, and
makes the node a plain node (`node.json` gets the role `agent`). The node dials the
controller address its `node.json` has; on the first controller, which has none, give the control endpoint it is to
dial, and the reset is refused without it:

```sh
torngatd member reset --controller 192.0.2.10:7443
```

Copies of an old store that a [restore in place](backup.md#restore) set aside in `/var/lib/torngat-controller/replaced/` are
left as they are and listed. `torngatd member reset --replaced` deletes them, after you type `yes`, and nothing else.
A copy may hold the only record of changes made after the backup, so check that none is needed first. It refuses a
`replaced` that is a symlink.
After a `torngatd recover-store`, the controller's member key is in two places until then: in `member/` and in the
directory set aside under `replaced/`; that copy is as secret as the first.

After the start, the node runs as a plain node, and joins the cluster that makes it a member under a new number (after
a restore: the restored cluster). It keeps a note of the membership it cleared: if that membership is still current in
its cluster (the reset was run instead of a renewal), the node does not join it again, and says in its log to run
`torngat member renew <node>` on the controller; once renewed, it joins under the new number.

Each member has a number of its own, never given to another member, also after it leaves. `node get` shows the
node's membership in `status.member`:

| Field | Meaning |
|---|---|
| `id` | its number |
| `kind` | `controller`, or `non_voting` for a standby controller |
| `state` | `adding` when the role was given, `learner` once it is in the store's group, `ready` once it has caught up; `removing` once the role is taken away, then `removed` for good. (`voter` is a controller's.) |
| `address` | where the other members reach it (`ip:port`) |
| `since` | when it entered its state |

The address is the one given with `--peer-address` (`spec.peer_address` in the API), or else the address the node's
connection to the controller comes from, as the controller sees that connection (`status.control_address`), at port
7445: never what the node reports about itself. **Behind address translation or a proxy between the node and the
controller, that is the translator's or the proxy's address, not the node's: give the address explicitly.** Give it too
when the members use a network of their own, and where you want the address to rest on your word alone: without it, the
program that the nodes connect to says what the address is. Without `--peer-address`, `set-roles` prints the address
that was recorded.

While the membership is `adding`, its address can be corrected with the same command:

```sh
torngat node set-roles n2 compute,standby-controller --peer-address 10.0.1.2
```

Once it has moved on (any other state), its address cannot change: the call is refused and says so. A different
`--peer-address` is refused on a member being removed, and also in the same call that takes its role away. If a
correction reaches the membership only after it has moved on, the call is refused, says which address the member
keeps, and nothing of that call is saved (its roles and other settings stay as they were): send it again without the
address. If another change of the node came in between, that change stays, and only the node's `spec.peer_address` is
set back to the address the member keeps.

Giving the role is refused, and nothing changes, for a node that:

- is not `active`, or not enrolled;
- holds its key in a file while the cluster requires TPMs ([TPM policy](#add-a-node));
- has no address to use: none given, and its connection's address is unknown or one that other machines cannot reach
  (loopback, link-local, broadcast, the unspecified address);
- also has the role `controller`, or is a voter (the first controller: member 1, or a restored controller's new number);
- is still being removed (`state` `removing`): give the role again once it is removed;
- is in a cluster made by a version without memberships (no member can be added there).

A node that is a member (whatever its state but `removed`) cannot be [removed](#remove-a-node): take its role away
first. A member that is taken away stays `removing` until a later version removes it.

When two changes of a node's roles cross, or the node changes between the check and the membership being made, the
roles can be stored without the membership they ask for. The call is then refused, and says so:

- "the roles of node … were stored, but no member of the store was made: …": the reason follows (the node is no longer
  `active`, no address can be used). Take the role away, or set the roles again once the reason is gone.
- "node … cannot be made a controller now: …; nothing of this update of node … was saved": a standby controller was
  given the role `controller`, and between the check and its membership becoming a controller's, its key storage or
  the cluster's boot setting changed so that it no longer passes (the reason follows). The node keeps
  `standby-controller` and its membership. Send the update again once the reason is gone.
- "node … cannot be made a controller now: …; the roles of node … were stored, and its member record … is still a
  standby controller's": the same, but another change of the node came in between, or `compute` could not be given
  back (a force of its removal waits), so this update was not undone. What to do depends on the roles as stored:
  - they still hold `standby-controller`: the membership stays as it is. Send the same update again once the reason
    is gone, or take the role `controller` away.
  - they no longer hold it ("the node no longer holds standby-controller"): the controller may end the standby
    membership at any moment. To keep it, give the node `standby-controller` back in place of `controller`.
    Otherwise send the same update again once the reason is gone: while the membership is still a learner or ready
    it becomes a controller's; once it is being removed, send it again when `torngat member list` no longer lists
    it, and a new controller membership is made.
- "node … cannot be made a controller now: …; this request did not make node … a controller, and the roles of node …
  were stored. An earlier ask of this request lost its answer, so member record … may still become a controller's":
  the controller asked twice for the membership to become a controller's, because the answer to the first ask was
  lost; the second ask was refused (the reason follows). The roles are stored as sent and nothing was undone, since
  the first ask may still have changed the membership. Run `torngat member list` to see which happened:
  - the membership is a controller's: the update is done.
  - it is still a standby's and the node holds only `controller`: the controller marks that standby membership
    `removing`, because the node no longer holds `standby-controller`. Once `torngat member list` no longer lists it,
    send the same update again: a new controller membership is made then.
- "node … holds the role, but its member record … is being removed": the role was taken away by another change in the
  meantime. Wait until the membership is removed, then set the roles again.

If `status.controller_refusal` shows on a node, its controller program refuses to start: `recovery_cut_short` says a
`torngatd recover-store` was cut short ([A recovery cut short](backup.md#a-recovery-cut-short)). It is what the node
reports, a hint, and nothing acts on it: before you run `recover-store`, check on the node that
`/var/lib/torngat-controller/recover.json` exists, or that `journalctl -u torngat-controller` has the line
`... was cut short on this node`.

`status.membership` is what the node reports of its membership of the store, read from its own `node.json`. It has
at most one of three parts:

- `held`: the node is a member (`cluster_uid`, `id`, `kind`: `controller` or `non_voting`);
- `cleared`: its membership ended, and the directories of its controller, serving, operators' and customers' programs (`/var/lib/torngat-controller`, and that name
  with `-serve`, `-platform` and `-tenant`) were emptied since the agent last started (or there were none): the node holds nothing of that cluster's memberships at that `id` or below;
- `clearing`: its membership ended, and one of these directories is not emptied yet. `reason` says why:
  - `pending`: the wipe has not finished yet (seconds);
  - `no_evidence`: the controller program has no evidence of its own that the membership ended. Nothing is removed
    until it has, or until you run `torngatd member reset` on the node (mask and stop the agent first, as in
    [Clear a standby's copy](#clear-a-standbys-copy));
  - `busy`: another process holds one of these directories;
  - `recovery_cut_short`: a `torngatd recover-store` was cut short there
    ([A recovery cut short](backup.md#a-recovery-cut-short));
  - `no_wipe`: the base image has no `torngat-controller` user, so nothing empties the directory: install the node
    again from this release's host image;
  - `unknown`: any other failure; `journalctl -u torngatd -u torngat-controller-wipe -u torngat-controller-serve-wipe
    -u torngat-controller-platform-wipe -u torngat-controller-tenant-wipe` says which.

The wipe is tried again every minute. Only the last wipe counts: one that fails after one that succeeded makes the
membership `clearing` again. `"unknown_parts": true` means the node is of a later release and reported something
this release does not know: it is never read as a node that holds nothing, whatever else the report shows. `{}`
(none of the three, and no `unknown_parts`) means the node never held a membership, or ended one under a
release before this one: a node that ended a membership under an earlier release and still has its store and keys
in `/var/lib/torngat-controller` also reports `{}` (no migration: run `torngatd member reset` there). A node that
was reset with `torngatd member reset` reports `cleared` or `clearing`. No `membership` at all means a node of an earlier release,
or a node that has not reported since a [restore](backup.md#restore) or a [recovery](backup.md#recover) (both drop the
reports the store held).
`status.membership_time` is when the controller received that report (set by the controller, never by the node). What the
node reports is its word, not a proof that the keys are gone from its disk; this release shows it and decides nothing
from it.

If `status.member_error` shows on the nodes, a membership record cannot be read (written by another version, or
damaged): no node's membership can be told, and no member can be added until it is repaired.

## More controllers

The first controller is the node where you ran `torngatd init`. The role `controller` on another node makes that node a
controller of the cluster: it receives a copy of the store and the two keys that a controller needs to lead (the key of
the cluster's certificate authority and the platform key), then runs the controller's services and becomes a voter of
the store. Once it votes, it can lead the store.

The nodes follow the controller that leads the store. Each node keeps the list of controllers the leader sends it
(`/var/lib/torngat/controllers.json`) and tries, in order: its own controller services if it is a controller, the
controller that served it last, the others of its list, then the controller address of its `node.json`. A controller
that does not lead refuses the node and names the one that leads, which the node tries next. Every node must therefore
reach port 7443 of every controller. When leadership moves, the nodes go to the new leader within seconds; their
instances keep running and are not started again. A controller that stops answering (power lost, a network cut) is
left within 10 seconds; being served by the next leader can take up to about 25 seconds in all, the time for the
others to choose it and for the node to try the controllers of its list. On a controller, its own entry of the list is
left out: it tries its own services first.

A node and a controller of two consecutive releases work together: each release speaks its own number of the
control protocol and the one before it, and a node that shares none with the controller is refused, logs why once a
minute, and keeps running what it runs. `torngat node get NAME` shows the node's number (`status.control_protocol`).
See [Controllers and nodes of two releases work together](changes.md#controllers-and-nodes-of-two-releases-work-together).

The `controller` address of a node's `node.json` may be a DNS name (`ctl.example.org:7443`): the node tries it after
its list, and a name you point at the controllers that remain, or at a restored one, keeps reaching the cluster
whatever happens to their addresses.

The API answers on every controller. One that does not lead checks who asks, then sends the client to the controller
that leads, at its peer address (the client follows, see [the command-line client](cli.md#connect)). Port 8444, the operators' API, does
the work of an administrator's key. Port 8443, the customers' API, does that of their people and service accounts, and refuses
an administrator's key on every controller. So keep each controller's network API listeners there, or on every
address: the customers' program warns at start when `--api-tls` does not take it, the operators' program when `--platform-api-tls` does not. Give
the client the address of every controller, and let the machine you administer from reach ports 8443 and 8444 of each. A
controller that is being made a voter (`learner` in `torngat member list`) answers the API too, as one that does not
lead. A [standby](#standby-controllers) answers the operators' API in the same way, so it may be in the client's list. A
controller or standby that has just joined and not yet caught up with the administrator keys answers `503` with
`Retry-After`, to any client that presents a certificate. The client then tries its next address. During
an election no controller leads for a moment: the API answers `503` with `Retry-After`, and the client tries its
next address, then the list once more. An SSH tunnel to a controller's loopback listener works on the leader only.

Joins work at any controller too. One that does not lead passes the join's connection on, whole and unread, to the
controller that leads, at its peer address, port 7444: the joining node checks the leader's certificate against the
token's CA pin, as always, and the token travels inside TLS from the node to the leader. So keep each controller's
join endpoint (`--join`) on its peer address at port 7444, or on every address (the default): the serving program warns
at start when it does not take it, and let every controller reach port 7444 of the others. A controller passes a
connection on once: one that comes from another controller's address is answered where it arrives. Passed on, a
connection lasts at most 3 minutes, 60 seconds without a byte, and 64 are passed at once on each controller; more are
closed. A caller that opens a connection and then sends nothing holds one of the 64 for up to 60 seconds: if joins
through a controller fail while many connections are open to its port 7444, join at the leader. When no controller leads, or the leader cannot be reached within 3 seconds, the controller asked answers
itself: `UNAVAILABLE`, "no controller leads now, or this one cannot reach it: run the command again" (it names no controller to a node that has not joined yet); run `torngatd join` again
a few seconds later. A controller of the version before passes nothing on: while two versions run, join at a
controller of this version, or at the leader. A joined node is served once it reaches the leader's port 7443.

If a node can reach no controller of its list any more (after a [restore](backup.md#restore) on a machine with another
address, and no DNS name in its `node.json` that points at it), give it the new address. On the node, as root, with
`torngatd` stopped (instances keep running):

```sh
systemctl mask --runtime torngatd
systemctl stop torngatd torngat-controller
torngatd set-controller 10.0.0.9:7443
systemctl unmask --runtime torngatd
systemctl start torngatd
```

It forgets the node's list, then writes that address in `/var/lib/torngat/node.json`; the node learns the list again
from the controller that leads. A restore on the address of one of the old controllers needs none of this.
`torngatd member reset --controller <host>:7443` forgets the list too.

How many controllers to have: the store needs a majority of its voters to work. One voter needs itself; two voters
need both, so two controllers tolerate the loss of none (one down stops every change); three need two, and so do
four (each tolerates one down); five need three. Add controllers one at a time: each becomes a voter on its own.
While there are exactly two voters, `torngat member list` warns that the store needs both: if one is lost for good,
the cluster can only be rescued by a [restore](backup.md#restore) or a [recovery of the one
left](backup.md#a-cluster-that-lost-most-of-its-controllers). Give a third controller the role, or take one
away while both answer.

Before you give the role, check that the node passes these checks; the command refuses it otherwise and says why:

- the node is `active` and joined with its key held in its TPM (a node that joined with a key in a file cannot become
  a controller, whatever the cluster's TPM setting);
- the cluster's boot setting names certificates in its `boot` and `db` lists (`torngat boot show`): the node gets the
  keys only after it proves what it booted, and without these lists no proof can pass;
- the node has a peer address, as for a [standby controller](#standby-controllers).

```sh
torngat node set-roles n3 compute,controller --peer-address 10.0.0.3
torngat member list
```

What happens then, by itself, once the node is connected:

1. The node becomes a member that does not vote, exactly as a standby controller does: it receives a copy of the
   store, then every change. Its membership is `adding`, then `learner`.
2. The node asks the controller for a certificate for its own name, for a key it makes and keeps.
3. Once it has caught up, the node asks the leading controller for the keys, over the members' own connection (their
   peer addresses, port 7445), with its member key: they never travel on the node's connection to the controller. The
   controller first asks the node, again, to prove what it booted (its TPM signs it), and checks the answer. If everything holds, the controller marks the membership and sends
   the keys. The node checks them and writes them as the first controller keeps them (`/var/lib/torngat-controller/pki/ca.key`,
   `/var/lib/torngat-controller/keys/platform.key`, readable by the controller program's user `torngat-controller` only). The node's log says `holds the cluster CA's key and the
   platform key`.
4. The node reports that it holds them; the controller compares that with its own keys and marks the membership
   `ready`.
5. The node is told to run the controller's services: it writes the role `controller` in its
   `/var/lib/torngat/node.json` (its log says `this node runs the controller's services from its next start`) and
   restarts `torngatd`. Its instances keep running through the restart. It then starts its own services, signs the
   certificates of its programs with the CA key it holds, and reports that it runs them once that program serves. It also deletes the controller certificate
   the leading controller issued it in step 2 (`/var/lib/torngat-controller/member/controller.pem` and `controller.key`; its log
   says `removed the controller certificate a leader issued`): nothing revokes a certificate, so a copy of it taken
   before stays valid until it expires (30 days). If the deletion fails, the log says so and it is tried again at the
   next start.
6. The leading controller makes it a voter, once the node runs a release at least the cluster's level, has caught up,
   answered within the last 5 seconds, and every voter has its `ready` membership (it waits up to 10 seconds for all
   of them, then goes on when a majority has it). Its membership becomes `voter`; `torngat member list` shows it as
   `voter`, with `RAFT` `voter`.

A node made a controller holds the cluster's CA key and platform key as files readable by the user
`torngat-controller` only (and by root).

`torngatd set-admin-key` and `torngatd new-recovery-code` work only on a controller that is the only voter of its
store: with two or more voters there is no way to set the administrator's key on the node or to replace the recovery
code short of a [restore](backup.md#restore). Administrator keys are added and removed through the API on any cluster
([Administrator keys](cli.md#administrator-keys)).

Expect two to three minutes from giving the role until the node is a `voter`. While the node has the keys sent to it
and has not reported that it holds them, `torngat member list` says that the promotion is under way: there is nothing
to do. Once 3 minutes have passed since the keys were sent, it says to look at the node's log and, if they never
arrived there, to take the role away and give it again (see [Controller members](troubleshooting.md#controller-members)).
The 3 minutes are counted with the clock of the machine where `torngat` runs: keep it set by NTP.

The keys are given once per membership. A node asks at most once a minute, and after a refusal it waits a minute,
then longer, before it asks again. `torngat member list` says, under the table, what each controller member waits
for. Each refusal is in the controller's log (`controller keys refused`) and in the node's log, with its reason: see
[Controller members](troubleshooting.md#controller-members).

A standby controller can become a controller: replace its role (`torngat node set-roles n2 compute,controller`). It
keeps its membership and its number, once it is a `learner` or `ready`; its membership becomes a controller's
`learner`, and it then gets the keys as above. A controller does not become a standby again: take the role away, then
give `standby-controller` (a new membership, a new number).

**A node with the role and no controller's membership.** A node can hold the role `controller` while `torngat member
list` does not list it, or still shows it as `non_voting`: the answer was lost while the role was given, or its
standby membership was being removed at that moment. No controller's membership is made for it by itself. Send its
roles again with an administrator's key (`torngat node set-roles n3 compute,controller`), once a membership that is
being removed is no longer listed. Nobody else can do this, as the node gets the cluster's keys with it. An update
of such a node that leaves it the role `controller` is answered:

- `400 FAILED_PRECONDITION`, to everyone, while its standby membership is `adding` or `removing`, and, when it has
  no membership at all, while it does not pass the checks above;
- `403`, which names `platform.nodes.makeController`, after that, to someone who has a role and not a key.

What else that update changed (the labels, for example) is saved all the same, and the `403` says so. Somebody who
changes the labels of a node just as another person gives it the role `controller` can get this `403` too: the labels
are saved, and the message says so. A `409` or a `503` does not say it: read the node to see. A `503` is also the
answer when the administrator's key was removed after the update was saved; a `401` means that nothing was saved.

### Removing a controller

Any controller can be removed, the first one (where you ran `torngatd init`) included.

**Update every node first.** A node of the version before the one where nodes follow the controller that leads keeps
dialing the one controller address of its `node.json`, usually the first controller's. Once that controller is
removed, such a node is served by no controller: its instances keep running, but nothing reaches it until it is
updated (or given another address with [`torngatd set-controller`](#more-controllers)). `torngat node list` shows each
node's release (`AGENT VERSION`).

**Update every controller before you remove the first one.** A leading controller of the version before refuses the
removal, and a first controller of the version before, once removed, refuses to leave: it logs an error at each try
and keeps its copy of the store and the keys until it is updated, or cleared with `torngatd member reset --controller
<host>:7443`.

**Keep a controller that stays in the client's addresses.** If the addresses you give `torngat` (`--api`,
`TORNGAT_API`, and `--platform-api` if you give it) name only the controller you remove, the client reaches no
controller once it is gone: add the address of another controller first (see [the command-line
client](cli.md#connect)).

Taking the role `controller` away from a controller member that never voted ends its membership as for a standby: it
is taken out of the store's group, its membership becomes `removed`, and the node deletes its copy of the store, its
member certificates and the two keys, then restarts `torngatd` as a plain node.

Taking the role away from a controller that votes (`voter`) ends its membership the same way, in more steps: if it
leads the store, it first hands leadership to a voter that is caught up and answers, or else to one that answers;
within each of the two, one that stays comes before one being removed (which would hand leadership over again),
then one whose node reports that it runs the controller's services before one whose node does not (a staying
controller whose services have not started starts them within about a second of becoming the leader), then the
lowest number (so a caught-up voter being removed is chosen over a staying one that is behind, and hands
leadership over in turn);
it then stops voting, is taken
out of the store's group, and its membership becomes `removed`; the node then writes its role back to a plain
node's in `/var/lib/torngat/node.json` and restarts `torngatd`, which deletes its copy and the keys. It keeps its
member key until the node joins again, which uses that key again, or `torngatd member reset` deletes it. It does so only
once its list of controllers names another controller: as a plain node it goes to the controllers of that list. The
first controller has no controller address in its `node.json`; once a plain node, it uses the first other controller
of its list for that address. If a controller crashes, or leadership moves, at any of these steps, the controller
that leads next goes on from where the store says it is. It works while
that controller is down, as long as the other voters can work without it. The command is refused, and nothing
changes, when:

- it is the store's last voter;
- the other voters would not have a majority that answers now (for example, of three voters, one is already down:
  bring it back first);
- no controller leads the store at that moment (`503` with `Retry-After`: try again; a controller that does not lead
  sends the command on to the one that leads).

If a voter's membership is `removing` and stays so (`torngat member list` shows it as `removing` with `RAFT`
`voter`), the leading controller's log says why (`a voter being removed is not taken out of the voters now`). There
is no time limit: it stays `removing`, and a voter, until the other voters have a majority that answers again; then
the removal completes by itself. If that controller was down meanwhile, it is told to drop the role when it reaches
the controller again: it writes its role back to a plain node's, restarts, and deletes its copy and the keys. Until
then its own log says that the controller's services cannot start, or that its membership is over and it waits to be
told to leave.

A node that held the keys keeps them on its disk until it hears that its membership ended; nothing takes back a key
once it was copied. A controller removed while it was down, whose node is then deleted, never hears it: it keeps the
cluster's CA key and platform key (one whose node still exists is told when it starts again, and clears itself).
On such a node, stop `torngatd` and run `torngatd member reset`: it shows what it
clears and asks you to type `yes`; the node keeps its list of controllers, so `--controller` is not
needed, but it is needed on a node whose `node.json` has no controller address, such as the first controller (see
[Clear a standby's copy](#clear-a-standbys-copy)). Or wipe the node. Changing the
keys themselves is not possible in this version. A controller removed that never reports its membership cleared
(its machine is gone or cannot be started) keeps its removal waiting until you end the wait with
`torngat node force-remove <node> controller` ([End a removal's wait from the
controller](#end-a-removals-wait-from-the-controller)): it does not revoke the keys that machine holds.

A controller checks that its membership is current each time it starts its services. One that is already running
when it is removed keeps its API listeners open until it is told to leave or restarts, but it serves nothing: the
leader no longer answers it, so within 3 s of its removal's commit it answers every request `503` with `Retry-After`,
`torngat version` and a request without a key included, and the client tries its next address. It never leads, so it
makes no change to the cluster; the other controllers serve as before.

`torngat member renew` is refused for a controller. Inside a running cluster, take the role away instead of
clearing the node by hand. `torngatd member reset` (run on the node, with `torngatd` stopped) clears a controller
member as it clears a standby, and also deletes the two keys it was given; it is the way to clear such a node after a
[restore](backup.md#restore) of its cluster, which no longer reaches it (the restored cluster is a new one). On a
node whose `node.json` has no controller address (the first controller), give `--controller <host>:7443`.

After a restore of the cluster, every controller member's membership has ended and its role `controller` was taken
away: clear each such node with `torngatd member reset`, then give it the role again if it should be a controller.

Giving the role `controller` (or `standby-controller`) back to a node whose earlier membership is still being
removed is refused until the node has reported that membership cleared, so that its old copy and keys are gone
before it is made a member again (see [A removal waits for its node](#a-removal-waits-for-its-node)).

## Target host version

An administrator can record, for each node, the version of the host operating system image it is meant to run. The
target is stored and shown, and the node reads it when you run `torngatd host-update stage` on it: that command writes
only exactly this version (see [Updating a node's operating system](changes.md#updating-a-nodes-operating-system)).
Setting a target does not install anything, restart a node, or compare it with what the node runs.

```sh
torngat node set-host-version n2 2026.2.0   # a release version, year.release.revision
torngat node set-host-version n2 none       # no target
torngat node list                           # TARGET, beside OS (the version the node reports running)
```

`set-host-version` is `PATCH /v1/platform/nodes/{node}` with `{"etag": ..., "spec": {"host_version": "2026.2.0"}}`, the
same call as `set-roles`. A body that leaves `host_version` out keeps the target; to clear it send
`"host_version": null` (`set-host-version <node> none` does; `""` clears it too), with the etag. Changing the target (setting, replacing or clearing it) needs the etag you read with the node: a request without
one is refused (`FAILED_PRECONDITION`), and one with an old etag fails with a conflict (409), so that a setting someone
else made in between is not overwritten; read the node again and retry. A version that is not `year.release.revision` (a four-digit year, the release from 1, the revision from 0, no
leading zeros) is refused, and so is any change to a node that is being removed. Only an administrator sets it: a node
cannot set, change or clear its own target or another's, whatever it reports. A node can only read its own target,
never another's; a node that has not connected since its join (phase `joining`), or is being removed, gets no
answer: only an `active` node is served. Each change of the
target is written to the controller's log with the node's name, the old and the new version (`none` for no target);
the log does not say who made it, because the API has one administrator token.

## Instances on a node

Each instance is a systemd unit of its own, `torngat-vm-<uid>.service`, in `torngat-vms.slice`:

- It runs as a user of its own, made by systemd when it starts (`DynamicUser`): never root, never shared with
  another instance. It has no capabilities and `/dev/kvm` as its only device. The unit itself has no network
  (`PrivateNetwork`): the agent makes a tap for each interface of the instance and hands QEMU the open files, so the
  guest sees only its own interfaces.
- It sees little of the node: `/usr`, `/dev/kvm` and its own state. `/etc`, `/var` and `/run` are empty but for that
  state, and it cannot make any file. Its state is read-only for it but for its two files (console log, UEFI
  variables), which a short unit `torngat-vm-init-<uid>.service` makes at its first start (it sees no more of the
  node than QEMU does). Only the system calls of
  a service are allowed, none of the privileged ones; QEMU adds its own filter.
- Its memory is limited to the instance's plus 256 MiB and 1/16 for QEMU itself; its CPU to its vCPUs plus half a
  CPU, and its files to 256 MiB (a guest that writes that much to its console while `torngatd` is not running to
  trim the log is stopped). Its guest's disks have their own limits (volume types). It never makes a core dump.
- If something else than a file is found in place of its console log or UEFI variables, it does not start (its state
  was changed by something else than QEMU): look at `/var/lib/private/torngat-vm/<uid>/`, then remove what is wrong
  there (the UEFI variables are made again from the template, losing the guest's boot entries).
- Restarting or updating `torngatd` does not touch it. When the node shuts down or reboots, `torngatd` is stopped
  first, then `torngat-guests.service` asks every guest to shut down (ACPI power button) and waits up to 90 s for
  them, then what is still running is stopped. After the boot, `torngatd` starts the instances again.
- `systemctl status torngat-vm-<uid>` and `journalctl -u torngat-vm-<uid>` show QEMU's state and messages. A QEMU
  that writes more than 100 messages in 30 seconds (some times more on a disk with much free space) has the rest
  dropped; the journal says how many when it writes again. After such a flood, its last messages before it
  stopped can be among the dropped ones. The
  serial console is written to `/var/lib/torngat-vm/<uid>/console.log`, which stays after the instance stops: what
  the guest writes there is the tenant's. The directory is mode 0711 and the log 0606 (the UEFI variables 0600), so
  that `torngatd`, which runs without the capability to read other users' files, reaches the log; no other user gets
  that far, since `/var/lib/private` is root's alone. The directory (console log, UEFI variables) is removed once the
  instance is no longer on the node (deleted) and not running: a short unit `torngat-vm-forget-<uid>.service`, as the
  instance's own user, empties it, then `torngatd` removes it. Users read its end through the API. `torngatd` keeps its last 1 MiB: what
  is before is cut out every few seconds, so the file stays between 1 and 1.25 MiB (on a file system that cannot cut
  files, it starts over instead). The
  serial port is the socket `/run/torngat-vm-control/<uid>/console.sock` (still logged to `console.log`), next to its
  QMP socket `qmp.sock`: systemd makes both (root's, through the unit `torngat-vm-<uid>.socket`, which stops with the
  instance) and hands them to QEMU. `torngatd` holds the console's only connection while users have console sessions
  (at most 16 on a node at once, 8 of them of one project; one more is refused with `409 ABORTED`);
  do not connect to either by hand. Instances started before this version have theirs in `/run/torngat-vm/<uid>/`
  until they restart.
- Do not start or stop these units by hand: `torngatd` starts again what should run and stops what should not.

## Disks

A node's disks are in its inventory (`GET /v1/platform/nodes/<name>`, `status.inventory.devices` with `"kind": "disk"`),
looked at right after it connects and every 30 minutes; the node sends them again when something changed.

```json
{"id": "disk:nvme-eui.0025385b71b0a1e2", "kind": "disk", "model": "Example NVMe 1TB",
 "attributes": {"health": "ok", "protocol": "nvme", "serial": "S1234", "size_bytes": 1000204886016,
   "rotational": false, "kernel_name": "nvme0n1", "wear_percent": 3, "media_errors": 0,
   "critical_warning": 0, "available_spare_percent": 100}}
```

- `id` is `disk:` and the disk's most stable name in `/dev/disk/by-id` (WWN, then EUI, then model and serial): it stays
  the same over reboots, unlike `kernel_name`. A disk with no such name (a virtual disk without a serial) goes by its
  kernel name.
- `health`, from SMART (ATA, SCSI) or the NVMe health log, through `smartctl`:

  | `health` | Meaning |
  |---|---|
  | `ok` | the disk says it is fine |
  | `warning` | it works, with reallocated, pending or uncorrectable sectors, media errors, grown defects, less spare than its threshold, or 90 % of its rated wear used: replace it soon |
  | `failed` | the disk says it fails (SMART status, or an NVMe critical warning: reliability degraded, read only, backup or persistent memory failed) |
  | `unknown` | no SMART: a virtual disk, one that does not answer, or one asleep since the agent started |

- The counts are there as the disk reports them: `reallocated_sectors`, `pending_sectors`, `uncorrectable_sectors`
  (ATA), `grown_defects` (SCSI), `wear_percent`, `media_errors`, `critical_warning`, `available_spare_percent` (NVMe).
  Temperatures and hours are not kept: they change all the time (metrics, later). For the same reason the NVMe
  temperature warning is left out of `critical_warning`.
- A sleeping disk is not woken: it keeps what it said last. A disk that said `warning` or `failed` and then stops
  answering keeps it; one that was `ok` becomes `unknown`. Each disk has 30 s to answer.
- Loop, device-mapper, md, zvol and removable devices, eMMC boot areas and the hidden paths of multipath NVMe
  namespaces are not listed. `smartd` is not running: watch the inventory.

## Versions on a node

`torngat node list` shows the operating system and platform versions each node reports running (`OS`, `PLATFORM`)
and how its last update of the operating system went (`HOST UPDATE`: `FAILED <version>` when a new version was tried
and not kept, `unknown: <reason>` when the node could not tell); `torngat node get NAME` shows them in `status.host`.
See [A node's host image and last update](changes.md#a-nodes-host-image-and-last-update).

They help you notice a failed update. They are what the node says about itself and prove nothing about what it runs:
do not use them to decide that a node is patched or trustworthy (nothing establishes that today: the TPM attestation at
join proves the node's key, not its version). The controller checks their form, shows them, and never acts on them; a
host status it cannot accept shows as `unknown: not_accepted`. `FAILED` is inferred from what the two copies of the
operating system on the node's disk hold.

## Remove a node

```
DELETE /v1/platform/nodes/<name>
```

- Refused for the node the controller runs on.
- Refused while anything is on the node: storage pools, instances (also one that is `deleting`: it goes once this node has
  stopped it), host networks, an image it is importing, or a membership of the controllers' store that is not
  `removed` ([Standby controllers](#standby-controllers)), or a removed membership that still waits for the node to
  report it cleared ([A removal waits for its node](#a-removal-waits-for-its-node); for a node that is gone, end the
  wait first: [End a removal's wait from the controller](#end-a-removals-wait-from-the-controller)), or a removal of
  `compute` that is not over ([Take compute away from a node](#take-compute-away-from-a-node)). Move or
  delete them first; the message says what is left. Only what is on this node counts, by its id: a pool, a host
  network or an instance left by an earlier node of the same name does not hold the removal back.
- Then it is decommissioned (nothing more is placed there) and checked again; if something was placed on it in
  between, it is put back as it was and the removal is refused. Then the join tokens made for its name and not used
  are deleted (they stay deleted if the removal is refused after that: make a new one if you still need it). Then its
  identity goes (it can no longer connect to the controller, nor get any volume key, and its name can join again),
  then its record and its removal record of `compute`, in one write. `?etag=` makes it apply only
  to the node as you last read it (409 if it changed: its agent reports often, read it again).
- On the machine itself nothing changes: `torngatd` keeps trying to connect and is refused. Stop it, and wipe the disks
  if the machine leaves (its volumes are encrypted, their keys were only in the cluster). To join it again, remove
  the file `node.json` and the directory `identity/` from `/var/lib/torngat` and use a new token, made after the
  removal.
- Restoring a backup made before the removal brings its identity back: remove it again.
- A node joined again under the same name gets a new id (`metadata.uid`): it is a new node. Nothing of the removed
  node passes to it; make its pools and host networks again ([Changes](changes.md#a-node-is-known-by-its-id-not-only-its-name-breaking)).
- A lost node (dead, its pools and instances cannot be emptied) cannot be removed yet.

## Connection to the controller

Every node, the controller's own included, keeps one connection to the controller. Instances keep running while it
is down; only changes (new instances, keys, disks) wait for it.

- When `torngatd` starts, it waits a random time of up to a second before it connects, so that nodes started
  together (after a power cut) do not all arrive at once.
- When the connection ends or cannot be made, the node waits a random time before it tries again: up to 1 second
  the first time, then up to 2, 4, 8 and 16, at most 20 seconds. It goes back to waiting at most a second only after
  a connection that worked (the node got its work from the controller) for 2 minutes; a controller that comes back
  and drops the nodes again soon does not bring them all back at once.
- So after the controller restarts, the nodes come back spread over up to about 20 seconds after it is back (more
  often within seconds, when the controller was down for a short time). New instances are placed on a node only while
  it is connected.
- When the controller stops (`systemctl stop` or `restart`, or Ctrl-C), it first closes its control, join and API
  ports, so that nodes trying to connect are refused at once, gives the calls in progress a second, and then stops its
  store. A node whose call meets the stopping store is told to try again (`UNAVAILABLE`); `torngatd` logs no error of
  its own for it. Calls that arrive after the store began to stop are refused before they reach Raft. A call already
  inside Raft at that moment can still make the Raft library log an error line (`failed to send RaftMsg to RaftCore`,
  `raft stopped`): during a stop, those are expected and harmless. The stop takes a few seconds and at most a minute; a second Ctrl-C or SIGTERM ends it at
  once, with exit status 0 unless the daemon was stopping because of a fault (the store is made to survive that, as it survives a power loss); a stop that runs past
  the minute ends with status 1. If the daemon is hung so badly that it cannot handle the stop request,
  `systemctl stop` waits for the unit's stop timeout (two minutes) before the kernel ends it. Instances keep running, and their volumes
  stay open: they run in units of their own. A storage or network tool the node was running when it stopped gets the
  same treatment from systemd as before: a request to stop, and two minutes before it is killed.
- The controller's store answers every call within a bound: 5 seconds for a read, 10 for a write. A store that cannot
  answer by then (for example because its disk stalls) makes the API answer 503 `UNAVAILABLE` and tells nodes to try
  again, instead of making them wait. A write answered this way may still be carried out once the store recovers: read
  the object first before you repeat a change or a create (its etag tells you whether a change was made; a create
  repeated after it was made answers `ALREADY_EXISTS`).
- If the store stops by a fault (a disk error, data it refuses), `torngatd` stops too, with the error
  `store stopped by a fault: ...` in its log and exit status 1, and systemd starts it again. Instances keep running.
- If a node's join is cut by a controller stop or a change of leader while it is being recorded, `torngatd join`
  says "the join was not confirmed: run `torngatd join` again; the same token works if the node was not enrolled",
  or times out. The join was recorded whole or not at all. Run `torngatd join` again on the node with the same
  token: if the node was enrolled, this finishes the join within an hour of the enrolment; if it was not, the token
  is unchanged: the join uses it while it is still valid. After that hour, a node that was enrolled has a spent token:
  [remove it](#remove-a-node) and join it again with a new join token.
- A node cut off from the controller is usually back within two minutes of the network coming back: its connection
  survives a cut of up to about a quarter of an hour and recovers on its own. If the connection was lost meanwhile (a
  longer cut, or the controller restarted), the node's next attempt comes within 20 seconds of the network coming back.
- While it waits, the node looks at its certificate file (`identity/node.pem`) about once a second. When a new
  certificate it can use appears there (after [`torngatd renew`](#a-node-whose-certificate-has-expired)), it connects
  at once instead of finishing its wait: within a second of the file being written, or, if the node was trying to
  connect at that moment, as soon as that attempt fails (at most about ten seconds).
  The ten seconds bound the connection and the TLS handshake; a controller that accepts the connection and then
  never answers is not bounded yet, so the node may keep waiting on it.
- Each node's calls that come back at a fixed interval (its heartbeat every 2 seconds, its inventory every half hour)
  start at a random point of that interval, so that nodes that connected together do not call together.
- The controller's control endpoint (port 7443) has room for 8192 connections waiting to be taken, enough for a large
  cluster coming back at once. The kernel allows a listener no more than `net.core.somaxconn` (4096 by default); the
  image sets it to 8192. If you run `torngatd` as controller outside the image, set it there too, for example in
  `/etc/sysctl.d/`: `net.core.somaxconn = 8192`. Without it, the kernel drops connections past 4096 waiting ones, and
  their nodes try again later. When the kernel's value is lower than the queue a listener asks for, `torngatd` logs a
  warning when it starts that names `net.core.somaxconn`.
- Connections still being opened wait in a second kernel queue, limited by `net.ipv4.tcp_max_syn_backlog`, which
  this setting does not raise. With SYN cookies on (`net.ipv4.tcp_syncookies = 1`, the default, which the image
  does not change) the kernel still accepts connections past that limit; if you turned them off, raise it to 8192 too.

## Certificates

Each node has a certificate for its key (`identity/node.pem`), and the controller one of its own for its endpoints
(`tls/controller.pem`, for `tls/controller.key`) in `/var/lib/torngat-controller-serve`, one for the operators' API
(`tls/platform-api.pem`, for `tls/platform-api.key`) in `/var/lib/torngat-controller-platform`, and one for the customers' API (`tls/api.pem`, for
`tls/api.key`) in `/var/lib/torngat-controller-tenant`. They last one year.

- The controller renews its own certificate, for the same key, once two thirds of its lifetime have passed (about
  four months before it expires): when the program that has it starts, then every hour while it runs. The API's two are renewed
  the same way (log: `API certificate renewed`, and `operators' API certificate renewed`); its listeners present the
  new ones. Nodes see the new one at their next connection; connections already open go on, and nothing restarts. The
  log says `controller certificate renewed`. One that has already expired (a controller switched off for a long time)
  is renewed when it starts again.
- Every node renews its own certificate, for the same key, once two thirds of its lifetime have passed: its agent
  asks the controller over its connection, checks the answer (its key, its name, the cluster's CA), writes it to
  `identity/node.pem` and uses it from its next connection on. The connection it has goes on until then, at the
  latest until the old certificate expires; instances are never touched. The log says `node certificate renewed`.
  A failed renewal keeps the current certificate and is tried again after a minute, then two, up to an hour.
- On the controller's machine, the controller program also re-signs the node's own certificate when it is due or has
  expired (a controller switched off for a long time), at start and every hour; its agent renews it like any other
  node's too, and takes one renewed there from the file. A single-node cluster keeps running past one year without
  anything to do.
- A node's status shows its certificate: `status.certificate.expire_time` (the newest certificate issued to it),
  `renew_time` (from when the node renews it) and `warning`. The node also reports when the certificate it holds
  expires (`status.held_certificate_expire_time`, about every half hour). `warning` is true when the newest
  certificate or the one the node holds has less than a sixth of its lifetime left (about two months for one
  year), or when the node still holds an older one than the newest issued a day after it should have renewed (the
  answer was lost, or it could not write it): its renewal has not succeeded. Look at the node's log. The controller
  also logs `node certificate expires soon` once a day for each such node. `torngat node list` shows the expiry and
  `WARNING`.
- A node asks for a certificate at most once a minute; an attempt that is refused also counts.
- If both `tls/controller.pem` and `tls/controller.key` are missing on a controller (its first start, or removed by
  hand), the serving program makes a new pair, signed by the cluster's CA, at start (log: `no controller certificate: made
  one with the cluster CA`), as the operators' and the customers' program for the pair of their API. A key without its certificate (a start cut by a power cut) gets one
  at the next start. A certificate without its key, or a damaged file, stops it and its log names the file: remove
  the one that is there for a new pair to be made. A pair of another cluster (the node was set up
  again) is removed at start, with a warning, and made again.
- If the controller's own renewal fails, the log says why (`cannot renew ...`) and it is tried again an hour later;
  the current certificate stays in use. At start, a controller certificate that cannot be renewed stops the
  serving program only once it has expired.
- From this version on, the controller refuses an expired node certificate within seconds, including on
  connections that were already open: it checks it, on its own clock, at every call, and open connections end within
  5 seconds of the expiry (before, a node whose certificate had expired could keep working over connections it
  resumed). The node then stops getting work and keys; its running instances are not stopped. Keep the
  controller's clock right (NTP).
- Before deploying this version, look at the expiry of each node's certificate, on each node:

  ```sh
  openssl x509 -enddate -noout -in /var/lib/torngat/identity/node.pem
  ```

  Nodes renew their certificates from this version on; one that has already expired comes back with a
  [renewal token](#a-node-whose-certificate-has-expired).

### A node whose certificate has expired

A node that was off, or could not renew, for longer than its certificate lasts can no longer connect: the controller
refuses an expired certificate. Its instances keep running, but it gets no work and no keys. To bring it back with the
key it already has:

1. Make a renewal token for it:

   ```sh
   torngat node renewal-token n2 --out n2.renewal-token
   ```

   The token goes to a new file (mode 0600) and is never printed. Through the API:
   `POST /v1/platform/nodes/n2:renewalToken` with `{}` or `{"ttl_seconds": 3600}`; the answer's `token` is shown
   only then. A token works once, for that node only, and only with the key it is enrolled with (TPM or file): it
   gives no certificate for another key or name, and makes no new node. It lasts 24 hours unless asked otherwise
   (`--ttl-seconds`, from 60 seconds to 7 days). A new one for the same node replaces the previous one. It is refused
   for a node that is being removed, for one that has no identity (removed: [join it again](#add-a-node)), and for
   the controller's own node (see below).
2. Copy the file to the node, readable by root only, and run there:

   ```sh
   torngatd renew --token-file <file>
   ```

   It reaches the controller host of `node.json` on the join port (`--join-port`, default 7444), which needs no
   client certificate; `--controller HOST` asks another controller instead (any controller passes the renewal on to
   the one that leads; see below for why you may name the leader). It checks the answer as the agent does (its key, its name, the cluster's CA, valid now, later
   than the one it has) and writes `identity/node.pem`. A running `torngatd` uses it from its next connection on,
   within seconds ([connection to the controller](#connection-to-the-controller)): no restart. If `torngatd` is not running, start it.
3. Delete the token file: the token is used up.

A refused attempt does not use the token up, but the controller takes one attempt a minute from each address (for
IPv6, each /64), refused or not (`too many renewal attempts from this address`): wait a minute. Attempts from other
addresses do not hold a node back, but requests from the same address share its minute: nodes behind one NAT, or in
one IPv6 /64, and anything else that sends from there. A stray or hostile sender on that address can hold back the
renewal of a node there; renew from another address, or stop that sender. A renewal sent to a controller that does
not lead is passed on to the leader, which counts it under that controller's address (for IPv6, its /64): renewals
through one such controller share its minute, and anyone who reaches its port 7444 can hold them back. With IPv6,
controllers in one /64 count as one address, together with every node and other sender in that /64: one attempt a
minute for all of them. Give controllers and nodes separate /64s, or renew at the leader. To renew many nodes at once,
name the leader (`torngat member list` shows it): `torngatd renew --controller <leader> --token-file <file>`. Every problem with the token or the node gets the same answer, `invalid renewal
token`; the controller's log says which (`renewal token refused`). If the answer of a renewal that went through was
lost, the token is used up all the same: make another. `torngatd renew` warns when the token file can be read by
others than root.

Do not roll the controller back to an older version while a renewal token is outstanding: an older controller cannot
read the identity of a node that has one, and refuses that node until the controller is upgraded again (or the node is
removed and joined again). A token is outstanding until it is used, or until it has expired and the controller has
removed it: it does so about a minute after the expiry (64 tokens a minute at most), while it runs. A token replaced
by a newer one is gone, but the newer one is then outstanding.

The controller's own node needs none of this: its controller program re-signs its certificate when it starts, also once it has
expired. The API refuses to make a renewal token for it, and `torngatd renew` refuses to run there.

## Not there yet

- Removing a lost node: one whose pools, volumes and instances cannot be emptied. For a lost controller, forget
  its membership first ([a controller that is lost for good](#a-controller-that-is-lost-for-good)).
- Reads answered by a controller from its own copy: every request but the version is served by the controller
  that leads.
