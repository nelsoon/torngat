# Back up and restore the cluster

A backup has the cluster's CA, its platform key and its store: nodes, organizations, projects, instances, volumes, wrapped volume keys.
It does **not** have the data on volumes, nor any administrator's key: only their fingerprints, which are not secrets.

**It has what your customers wrote, and what opens their disks.** The file is encrypted, and the [recovery code](#recovery-code) opens it.
Whoever has both reads the identifiers of the customers' people, who may do what, and the instances' user data. The keys that open the
disks are in it too: whoever also gets a disk, or a copy of one, can read it. An administrator's key is enough to make a backup, and
does not open one.

## Recovery code

`torngatd init` shows it once. It opens the backups, and only it does: the cluster cannot read the backups it made.

- Store it away from the cluster, and not with the backups. **Whoever has both a backup and the code controls the
  cluster.**
- Lost, or on a cluster that has none: stop `torngatd` (instances keep running) and make another. Earlier backups still need the old one. It is refused while `torngatd` runs.
  Mask it first, so that nothing starts it while you work (an extension install restarts it), and unmask it before
  you start it again; a reboot unmasks it too ([The programs of a node](nodes.md#the-programs-of-a-node)):

  ```sh
  systemctl mask --runtime torngatd
  systemctl stop torngatd torngat-controller
  torngatd new-recovery-code
  systemctl unmask --runtime torngatd
  systemctl start torngatd
  ```

A new code does not close old backups. If the old code leaked, destroy them; whoever could also change the store can bring
the old code back.

## Back up

From your own machine, with your administrator's key file and your copy of the CA ([Connect](cli.md#connect)), while
the controller runs. Any controller works. Keep the file away from the cluster; make one every day and after important
changes:

```sh
name=torngat-backup-$(date +%Y%m%dT%H%M%S)
torngat backup save "$name" > "$name.sha256"
```

It saves the backup, encrypted, in a new file only you can read, and its SHA-256 beside it. Give both a new name every
time, as above, and never repeat one: the command refuses the name of an existing backup file and does not replace it,
but the shell empties the file after `>` before the command runs, so the SHA-256 you kept there is lost.

The backup has its name only once it is whole and checked: when the command fails, or a Ctrl-C stops it while the
backup is made or arrives, there is no backup file (delete the empty `.sha256`). A Ctrl-C at the very end can come too
late: the backup is then complete and saved, and the command says so. A command that is killed, or a power loss, can
leave a `.torngat-backup-...` file beside it: it is not a backup, delete it.

Check a copy later, on any machine, with both files in the current folder and `name` set to the backup's:

```sh
echo "$(cat "$name.sha256")  $name" | sha256sum -c      # torngat-backup-...: OK
```

- **What the SHA-256 proves:** the file is, byte for byte, the one the cluster sent. The cluster sends it with the
  backup, and the command compares it with what it received and with what it reads back from the file; it refuses a
  difference, and a cluster that sends none (an earlier release).
- **What it does not prove:** that the backup opens with the recovery code you hold, or that a restore works. Only a
  restore proves that. It does not prove who made the file either: whoever can change both the file and the SHA-256
  you kept can make them agree.

If it says that another backup is being made, try again when that one is done; that the cluster cannot make one now
(no controller leads), try again in a moment; that there is no recovery code, [make one](#recovery-code).

A backup opens only whole and unchanged. Test restoring from time to time, on a machine with no network.

## Restore

If a controller still answers, and customers are [suspended](organizations.md#suspend-a-customer), first save the list of
the suspensions, `torngat suspension list -o json` (`GET /v1/platform/suspensions`), away from the cluster: you need it after the
restore.

1. Make sure that the old controllers are all off and never come back: two at once corrupt the cluster. If one was
   stolen, do not restore: its disk may hold the CA and platform keys. Reinstall. Off means powered off for good, or
   its agent masked and stopped. A stop alone is not enough, and neither is a `--runtime` mask: `torngatd` starts
   again at the next boot. On each old controller that runs, or may be started again, except one you restore on in
   place, run `systemctl mask torngatd` (without `--runtime`), then `systemctl stop torngatd torngat-controller`.
   Its instances keep running. To use that machine again, after you have cleared it (see "Controllers of then",
   below), also run `systemctl unmask torngatd` before you start `torngatd`.
2. Choose the machine. Either:
   - a new machine: [install](install.md) a node up to sealing it, with the **address the other nodes know the
     controller by**, and the new disks or the old ones with the volumes; or
   - in place, a node of that cluster (a controller whose store is lost or wrong, a standby controller, or a plain
     node): mask and stop `torngatd` on it (`systemctl mask --runtime torngatd`, then
     `systemctl stop torngatd torngat-controller`). It keeps its name, its key and its volumes.
3. Check the backup's date and cluster when asked, then go on:

   ```sh
   torngatd restore --backup torngat-backup-... --admin-key torngatk1-sha256:...
   # A machine installed again with LVM data disks, once for each disk: lvm lvmdevices --adddev <disk>
   systemctl unmask --runtime torngatd
   systemctl start torngatd
   ```

   A machine installed again does not find an LVM pool until each of its data disks is added again, and the
   instances that use the pool cannot start until then: add them before you start `torngatd`
   ([storage](storage.md#nothing-is-opened-by-itself)).

   `torngatd restore` asks for the recovery code: type it and press Enter. On a terminal it is not shown as you type
   it; it can also come from a pipe on standard input. A Ctrl-C at that prompt leaves the terminal without echo: bash
   turns it back on, in other shells type `stty echo` (or `stty sane` if the terminal still misbehaves). Do not
   suspend it with Ctrl-Z: after `fg` the rest of the code is shown as you type it.

   Run it as root: it does the controller's part of its work in `/var/lib/torngat-controller` as the user
   `torngat-controller` by itself. Every restore takes `--admin-key`, on a new machine and in place: the restored cluster's one administrator key
   (named `admin`). The backup's keys are not restored, so a key removed since the backup does not come back. Without
   it the restore is refused before anything is written.

4. Make the other nodes reach it: each node tries the controllers of its list (`/var/lib/torngat/controllers.json`),
   then the controller address of its `/var/lib/torngat/node.json` (`controller`). Give the restored machine the
   address of one of the old controllers, or point the name the nodes were joined with at it; otherwise, on each node,
   stop `torngatd`, run `torngatd set-controller <host>:7443` with the restored controller's address, and start it
   again ([More controllers](nodes.md#more-controllers)). A node that reaches the restored controller replaces its
   list with it.
5. Make a new backup.

On an empty `/var/lib/torngat`, the restored node takes the name of the controller that made the backup, or the one
given with `--name <node>`, which must not be the name of another node of the backup (that node's records would
become the new machine's): to make such a node the controller, restore in place on it. In place, the node keeps its
own name (`--name` is refused).

The restored node keeps the node id (`metadata.uid`) of the backup's record of its name, whatever key it holds now:
a controller installed again on the same machine, with its data disks, finds its pools and volumes again (an LVM
pool once its disks are added again, step 3). Restore
under the name of the machine you restore on: under another node's name, the restored machine takes that node's
pools, host networks and instances. A name the backup has no record of gets a new id.

A backup made by an earlier release, whose node identities have no node id, is refused before anything is written:
"this backup was made before node ids: it cannot be restored by this release".

A restore in place checks everything it reads on the node before it asks you to confirm, and is refused, with nothing
moved or written, when the node's cluster CA (`identity/ca.pem`) is not the backup's (a node of another cluster), when
the node's key is in a file while the backup's cluster requires TPMs, when the node holds a cluster CA (`pki/`) or a
platform key (`keys/platform.key`) that is not the backup's, when its node certificate (`identity/node.pem`) is missing
or cannot be read. A lone `pki/ca.pem` or `pki/ca.key` (a restore cut between the two files) that matches the backup
is accepted and the missing file is written; one that does not is refused as another CA than the backup's.
Once you have typed `yes`, it names the other controllers that the node's copy of the store holds (`The old store names
another controller: ...` or `other controllers: ...`): each still holds the old cluster's keys, and a restore does not reach it. Stop each for good,
or clear it with `torngatd member reset` before it starts again (on the old first controller, add `--controller
<host>:7443`, the restored controller's control endpoint; see "Controllers of then" in the list of what a restore
keeps, below). It names apart the controllers that the old copy records as removed (`Controllers the old store records
as removed: ...`): any that was away when it was removed may still hold the keys, so treat each the same. If that copy
cannot be read, it says so and gives the same advice for every old controller; the restore goes on either way. It moves the
node's copy of the store, if it has one, to `/var/lib/torngat-controller/replaced/<old cluster uid>-<UTC time>/` (`-2`, `-3`, ... added when run again within the same second) with its old
membership (`section.json`), and never deletes it: that copy holds the old cluster's keys, wrapped. Each restore in
place makes another such directory. Delete them when you no longer need them, with `torngatd` stopped:

```sh
torngatd member reset --replaced
```

If a restore on an empty `/var/lib/torngat` fails halfway, remove what it made in `/var/lib/torngat` and
`/var/lib/torngat-controller` before trying again (its message names both): it will not run over a partial setup. If a restore in place stops part-way (a crash, a power cut, an error after you confirmed),
run the same restore again: it sets aside what the interrupted one left (one more directory in `replaced/`) and
finishes. The node's copy of the old store is in the first of those directories; move it back from `replaced/` if you
want the old store again. A copy may then be split across two directories (`store/` in one, `member/` in the other),
or have no `section.json`.

On a new machine the controller gets a new identity; in place it keeps its identity. A new identity with its key in
the TPM comes with a new attestation key, checked and recorded as `init` does it (its `Attestation key:` line, see
[install](install.md); a TPM whose endorsement certificate cannot be read stops the restore, as it stops `init`), so
the restored controller can prove its boot. Either way the administrator's
key given with `--admin-key` is the only one the restored cluster takes. The admin token of a backup made by an
earlier version is not restored either: that version's `torngatd` refuses to start on the restored store. An
`admin-token` file left by an earlier version is neither read nor removed (`torngatd member reset` removes it). In
place on a node whose key the backup does not know (it joined after the backup), restore says that the node cannot
prove its boot (it has no attestation key on record) until it joins again with its TPM. Clients keep the same CA file. Other nodes connect again by themselves, because the
cluster's certificate authority is the backup's. A restored controller is a new cluster: its store gets a new cluster
identity, which the controller keeps for good. Backups record their cluster's identity, and restore shows it.

The certificates of the API and of the controller's endpoints, and their private keys, are not in the backup. On a
new machine the controller makes new ones when it first starts. In place it keeps those of the machine, with their
keys: that of the nodes' endpoints in `/var/lib/torngat-controller-serve/tls`, that of the operators' API in
`/var/lib/torngat-controller-platform/tls`, that of the customers' API in `/var/lib/torngat-controller-tenant/tls`. To replace them (if someone may have read them, for
example), remove them while the controller is stopped; it makes new ones when it starts, and clients and nodes notice
nothing:

```sh
systemctl stop torngatd torngat-controller
rm /var/lib/torngat-controller-serve/tls/controller.{pem,key}
rm /var/lib/torngat-controller-platform/tls/platform-api.{pem,key}
rm /var/lib/torngat-controller-tenant/tls/api.{pem,key}
systemctl start torngatd
```

A copy of the old keys stays usable until their certificates expire (a year at most).

The cluster is then as it was at the backup:

- **Instances made since then are stopped and removed** from their nodes, by each node itself, when it first connects
  to the restored controller (its log says, for each: `the controller does not want this instance here: it is
  stopped and removed, its disks stay`). Their console logs and UEFI variables go with them. Their disks are never
  deleted: they stay on the node, closed, and cannot be read without their keys (gone with the restore); the node
  reports them in their pool's message as volumes the platform does not know, until you remove them or restore a later
  backup that has them. Until a node connects, its instances made since then keep running, and their network
  addresses, free in the restored controller, can be given to new instances. Instances deleted since then start again,
  if their disks still exist: one whose disk was deleted too does not.
  Use the latest backup.
- **A volume deleted since then is listed again, but its data does not come back**: deleting it overwrote its
  encryption header. It says `the encryption header is gone: the volume is not formatted again`, and an instance that
  uses it stays `starting`: delete both.
- **The suspensions are those of then.** One that was resumed since is back: the customer's instances stop again. One that was
  made since is gone: **the instances it kept stopped start** as soon as their node connects. Compare
  `torngat suspension list` with the list you saved as soon as the restored controller answers, if you can before the other
  nodes reach it (step 4): suspend again what is missing, and resume what came back. Compare LEVEL and DELETES too, and set
  them right with `torngat suspension change`: a suspension is back as it was then. **One that you raised to `stopped` since is at
  `changes` again, and its instances run**; one that you made refuse deletes since can allow them again. Without a saved
  list, the logs of the old API servers have a line with `operator_suspension` for each suspension, each change and each resume. A
  later version will compare them for you.
- Volumes made since then are unknown, and their keys are gone: their data is lost. So is that of a volume which was made
  before the backup and first used after it: it is still listed, but with an error, as its disk does not open.
  If an instance that uses such a volume still runs after the restore, copy its data off before the instance stops: the
  disk is open until then, and never again.
- A node that joined since then must join again: on it, stop `torngatd`, remove `node.json` and `identity` from
  `/var/lib/torngat`, and use a new token. One that was removed since then is accepted again. A node that was
  [registered in advance](nodes.md#register-a-node-in-advance) and joined since then comes back as a registration, so
  its next join needs a token made for its name (or delete the registration first); the node you restore on is the
  exception: its registration is not restored.
- The keys of volumes and projects deleted since then come back, and so do the projects: delete them again. A backup
  holds every key of its moment, so a key that was destroyed later is still in it: delete old backups that you no longer
  need.
- From a backup made by a version whose project keys went by name, the [disks of
  projects](changes.md#the-disks-of-projects-are-lost-at-this-update-breaking) cannot be opened.
- The session of everybody who signed in does not come back: they sign in again.
- **The [local users](../user/users.md) of organizations are those of then, with their passkeys.** One who was deleted since is there again,
  a passkey that was taken away or reset since signs in again, and a code that was used since can be used again until its
  time is over. Their [groups](../user/users.md#groups) and who is in them are those of then too: whoever was taken out of one since is in it
  again. Tell each
  organization to look through its users, their passkeys, its groups and who is in them. An organization's [super
  admin](organizations.md#its-super-admin) comes back as it was, too: ask for another recovery if one was made since.
- Join tokens do not come back: make new ones. Nodes' renewal tokens do not come back either: a node whose
  certificate has expired joins again.
- Settings are those of then, such as whether nodes need a TPM, and which TPM makers' certificates are trusted.
- Memberships of the controllers' store ([Standby controllers](nodes.md#standby-controllers)): every membership of
  the backup ends (`removed`), and the restored controller becomes a new member, under a number no member of the
  backup had; it is the store's only voter and the cluster's first controller. It keeps the peer address its node had
  in the backup, unless you give `torngatd restore --peer-address <ip>[:<port>]` (a machine with another address),
  which also becomes the node's own `spec.peer_address`; restore prints which address it has. When the backup has
  none for the node (it was not a member then, or the backup was made before memberships existed), `--peer-address`
  is required: without it the restore is refused before anything is written.
- Standby controllers of then: you choose which ones the restored cluster keeps, by name, with
  `--keep-standby <node>` (once per standby). A standby removed since the backup was made is then not let back in by
  the restore. Restore prints every standby the backup has, kept or not. Before it writes anything, it refuses a name
  that is not one of them, the restored node's own name (it becomes the controller), a name whose node no longer holds the role `standby-controller` in the backup (give it the
  role after the restore instead), and a backup holding a node record it cannot read (`a node record of the backup
  cannot be read`: whether that node holds the role cannot be told; restore an earlier backup, or repair that record
  in the old cluster and make a new backup). Every old membership ends (`removed`). Every node not named loses its role
  `standby-controller`, whatever state its membership was in (give the role again later to make it a standby). A kept
  standby keeps the role, and the restored controller, once it runs, makes it a member again with a new number, with
  the same checks as when the role is given (the node active, enrolled, its key in its TPM when the cluster requires
  it, a peer address); `torngat member list` shows it. Its peer address is the one the backup holds for it (the node's
  `spec.peer_address`, else the address its connection to the controller comes from); if the node has moved, set its
  address with the role (`torngat node set-roles <node> <its roles> --peer-address <ip>`) before it becomes a member,
  or while its membership is still `adding`. The restored cluster is a new one, and those nodes hold the old one's copy of the store, which they keep,
  refusing what the restored cluster tells them, until it is cleared. On each kept standby, clear its copy
  ([Clear a standby's copy](nodes.md#clear-a-standbys-copy)); clear the others' too, to free their disk:

  ```sh
  systemctl mask --runtime torngatd
  systemctl stop torngatd torngat-controller
  torngatd member reset
  systemctl unmask --runtime torngatd
  systemctl start torngatd
  ```

  The restored controller makes a kept one a member only once its node reports that it holds no membership, in a
  report sent to the restored controller (the restore drops what the backup holds of the nodes' reports: a node may
  have joined the old cluster since the backup), so only after this reset; it then joins the restored cluster and receives a whole new copy. Every membership of the
  backup is recorded as over at the restore: none of them waits for its node in the restored cluster. A kept
  standby that does not pass those checks gets no new membership until it does: the controller's log says why (`a node holds the role
  standby-controller but cannot become a member now`); fix the cause, or take its role away. Memberships that were
  being taken away stay so, and end by themselves.

  ```sh
  torngatd restore --backup torngat-backup-... --admin-key torngatk1-sha256:... --keep-standby n2 --keep-standby n3
  ```
- Controllers of then (voting or not, see [More controllers](nodes.md#more-controllers)): none is kept but the
  restored node. Their copy of the store and the keys they hold are of the old cluster. Each membership ends
  (`removed`), and every node other than the restored one loses its role `controller`, whatever its membership.
  Restore prints them all, and you cannot name one to keep (`--keep-standby` refuses it). On each such node that still
  runs, clear it, which also deletes the keys it holds; on a former voter, it asks you to type `yes`, and makes it a
  plain node that dials the controller address it has (on the old first controller, which has none, give the
  restored controller's control endpoint with `--controller <host>:7443`):

  ```sh
  systemctl mask --runtime torngatd
  systemctl stop torngatd torngat-controller
  torngatd member reset
  systemctl unmask --runtime torngatd
  systemctl start torngatd
  ```

  Then give it the role `controller` again if it should be a controller of the restored cluster: it becomes a new
  member and takes the restored cluster's keys once, as the first time.
- A backup made by an earlier version is refused before anything is written.
- Organizations made since the backup are unknown to the restored cluster, and their names are free. Before you create
  any, [compare them with your own list](organizations.md#after-a-restore).

## Before you install a controller again

Installing a node again **erases everything on the disk it is installed on**: on a controller, its copy of the store,
the cluster's CA key and the platform key. On the cluster's only controller they are the only ones: without a backup
and its recovery code, **the cluster is gone**. On any controller or standby controller:

1. [Back up](#back-up) first. Check that you have the file, outside the cluster, and the [recovery
   code](#recovery-code) that opens it.
2. The only controller, with or without standby controllers: install it, then [restore](#restore) the backup on it, in
   place of `torngatd init`. The restore ends the memberships of the standby controllers and says what to do with them.
3. One of several controllers, or a standby controller: **one at a time**, never two at once. Take the member's
   role away ([Removing a controller](nodes.md#removing-a-controller)) and wait until `torngat member list` no longer
   shows it, [remove the node](nodes.md#remove-a-node), install it, join it and give it its role again. Go on to the
   next only when `torngat member list` shows it back (`voter` for a controller, `ready` for a standby controller).

## A cluster that lost most of its controllers

The controllers' store needs a majority of its voters (see [More controllers](nodes.md#more-controllers)). When most
of them are lost for good (disks gone, machines destroyed) and one voter remains, that controller cannot start its
services: nothing can be changed in the cluster. Two ways out:

- [Restore](#restore) a backup: the cluster as it was at the backup, a new cluster.
- `torngatd recover-store` on the remaining controller: the same cluster (same uid, same CA, same keys) with what that
  controller's copy of the store holds, which is often newer than the last backup. It is for disaster recovery only.

Do not use `recover-store` when the other controllers are only down for a while, or cut off by the network: bring them
back instead, and the cluster goes on by itself. A recovery next to controllers that still run with a majority is
undone only when the recovered controller reaches them and their leader has led since more than a minute before the
recovery (see [The other controllers](#the-other-controllers)): the recovered controller then stands down, and what
was written to it in between is lost. If their leader changed after the recovery, they leave instead, and what they
hold is lost.

### Before you start

1. Make sure that every other controller is off. Each one still holds the cluster's CA key and platform key, and its
   copy of the store, where it is still a voter, until it stands down after the recovery (see
   [The other controllers](#the-other-controllers)).
2. On the remaining controller, mask and stop `torngatd` (`systemctl mask --runtime torngatd`, then
   `systemctl stop torngatd torngat-controller`). It stays masked until you start it again (below).
3. Look at what its copy holds, which changes nothing:

   ```sh
   torngatd recover-store --show
   ```

   It prints the copy's vote, its last log entry (`term-leader-index`) and the voters of each membership it holds. If
   more than one controller remains, run it on each and recover the one with the highest last entry: what the others
   hold beyond it is lost.

### Recover

```sh
torngatd recover-store --without k2 --without k3 --admin-key torngatk1-sha256:... [--keep-standby s4]
```

- `--without` names every other voter's node, once each: the command refuses any other list, and prints the one it
  expects.
- `--admin-key` is required: the recovered cluster's one administrator key (named `admin`), as for a restore. The
  store's other keys are dropped.
- `--keep-standby <node>` keeps a standby controller (once per standby); every other standby loses its role.

Before it asks anything, it checks the store (a copy of it: the store itself is never changed) and the node, and tries
to reach each other voter at its peer address (port 7445). The recovery is refused, with no way to override it, when
one answers:

- it completes a TLS handshake with a certificate of the cluster (its own, or another controller's: the message says
  which),
- it shows a certificate of the cluster that has expired or is not valid yet (or this node's clock is wrong), or any
  other certificate the cluster issued,
- it accepts the connection and closes it, or says nothing until the probe gives up, as a controller does to a caller
  it does not take or when it is stuck, or
- it starts TLS and stops before it shows a certificate.

Any sign of life from a voter's address stops the recovery: only a refused connection, no connection, an unreachable
host or network, or a certificate the cluster did not issue count as no answer. A firewall that drops the probe from
this controller's peer address gives no connection, which is no answer: the probe does not try again from another
address then. Make sure no firewall between the controllers drops port 7445 before you trust a `no answer`.

Stop that controller first, or, if a majority of the voters is up, start `torngatd` on this controller instead
(`systemctl unmask --runtime torngatd`, then `systemctl start torngatd`). It is
also refused when this node cannot make the probe itself (no certificate to dial with, its peer address cannot be
used): fix that and run it again. A voter that gives no answer is tried a second time. Then it shows what the copy
holds, what each other voter did (`no answer`, with the reason: refused, timed out, unreachable, or a certificate
the cluster did not issue; or `not probed`, for a voter without a recorded peer address), and what is lost. No answer proves nothing:
a controller cut off from this machine may still run. Check from a machine that reaches them before you go on.

To go on, type the first 8 digits of the cluster uid it shows. Anything else stops it with nothing changed. Right
after you type it, it tries the other voters again: one that came back meanwhile stops it, with nothing changed.
If you give up the recovery there, unmask the agent before you start it: `systemctl unmask --runtime torngatd`,
then `systemctl start torngatd`.

It then makes this controller the only voter of its store, and:

- ends every other membership (`removed`) and keeps this controller's own (same member number, same key, same peer
  address); new members get numbers from 1000 above every number it knows;
- takes the role `controller` and `standby-controller` away from every other node, except the standbys kept;
- drops the session of everybody who signed in: they sign in again;
- drops every join token and every node's renewal token (a node whose certificate has expired joins again);
- drops what each node reported of its membership of the store, as a restore does (a node may have joined since, in
  a change the recovery lost): a node is given a member role only once it has reported again to the recovered
  controller, which it does when it connects;
- keeps only the administrator key given;
- starts a new history: each node compares its state again at its next connection.

It sets the store as it was aside, untouched, in `/var/lib/torngat-controller/replaced/<cluster uid>-<UTC time>/` (deleted only
by `torngatd member reset --replaced`), and prints what it did. Never move that store back into place by hand: its
vote is below the recovered store's, it still has the lost controllers as voters, and it misses what was written
since. To go back, restore a backup.
Then:

```sh
systemctl unmask --runtime torngatd
systemctl start torngatd
```

and make a backup at once ([Back up](#back-up)).

### What is lost

Every change the other controllers accepted that this controller's copy does not hold: instances, volumes, networks
and deletes made since, nodes removed, roles changed. Instances made since are stopped and removed by their node when
it connects, as after a restore; their disks are never deleted. Volumes made since are unknown, and their keys are
gone.

Etags read before the recovery are not refused as after a restore (the cluster keeps its identity), and one of a lost
change can match a different, later change of the same object: after `recover-store`, read objects again before you
change them with an etag, and tell the projects' users to do the same.

### The other controllers

The recovered controller calls each of them at its peer address, every 10 seconds (every minute after 10 minutes),
for as long as one has not answered that it left: a former controller lost for good is called every minute for
ever, and holds the leadership on the recovered controller, until a way to forget it comes (#240, `forget`). If you
have given the role `controller` to other nodes since and leadership moved to one of them, it is handed back to the
recovered controller for these calls whenever that one is up and caught up. Once the recovered controller is being
removed, or is no longer a controller, nobody calls the former controllers any more (the leader logs `nobody calls
them any more` every minute): reset each one that comes back by hand (below). A former controller that starts again
is called within that time and stands down by itself:

- if its own copy has no working leader, or it leads and began to lead less than a minute before the recovery or
  after it, it answers that it left: it keeps that answer as the proof that its membership ended, writes itself away
  as a plain node and deletes its copy of the store and the keys it holds at its next start. One that has had no
  working leader for less than a minute (an election) is asked again. A former voter that starts alone, after
  the recovery, answers that it waits for about a minute, then that it left, and has deleted its copy within about
  two minutes of its power-on;
- if it follows a working leader, it keeps going: the answer of that leader decides. The recovered controller calls
  that leader too, also one it does not know (made a controller on that side after the split), where the former
  controller's records place it (never a controller of its own cluster, and a former one only under the name and key
  it holds for it);
- if it leads, and has led since more than a minute before the recovery, it refuses. The cluster that never lost its
  majority wins: see [A recovery refused](#a-recovery-refused).

A former controller leaves on an instruction to leave only with its own proof that its membership ended: its copy of
the store holds it as removed, the leading controller refuses it as a removed member, or it answered the recovered
controller that it left. Time without a working leader is no proof: a former controller that the recovered controller
does not call (or one whose copy of the store cannot start) keeps its copy until you reset it by hand (below).

An earlier version could, rarely, record that proof on a controller or standby whose membership had not ended, most
likely as its copy of the store started (the start after a recovery included). A wrong proof cannot be told from a
right one, and an update does not remove it. Such a member works as before, with three differences:

- it leaves at once when its own cluster tells it to, without checking;
- if `torngat-controller` starts while `torngatd` is not running, it runs nothing until `torngatd` is back, and logs
  `this program's copy records the end of its membership`. If a member that `torngat member list` shows as `ready` or
  `voter` logs that line, start `torngatd` on it;
- if this node's `/var/lib/torngat/node.json` no longer names a membership nor gives the controller's role (replaced,
  or put back from a copy made before the node was a member), its copy of the store and its keys are deleted at the
  next start of `torngatd`, where they would be kept otherwise. Do not replace that file on such a member.

The proof goes with the membership: once the node has left, or after `torngatd member reset`, a new membership starts
without one. There is no need to reset a member for this alone.

You may still reset one by hand before it starts: on that node, stop `torngatd` and run `torngatd member reset` (type
`yes` when asked; on the controller you ran `torngatd init` on, add `--controller <host>:7443` with the recovered
controller's control endpoint). It deletes its copy of the store and the keys it holds, and makes it a plain node.
Either way, give it the role `controller` again if it should be one: it becomes a new member and takes the keys again,
as the first time.

A standby kept with `--keep-standby` normally drops its copy and joins again by itself within a few minutes, under a
new, higher member number (`torngat member list` shows it). If it has not after about five minutes (its node logs
`cannot act on this node's membership` and its old member row still shows `in progress`; it turns `failed` after ten
minutes), stop `torngatd` and `torngat-controller` on it and run `torngatd member reset` (a standby is not asked to
confirm), then start `torngatd` again: the node reports that it holds no membership, and the recovered controller
makes it a member again.

A standby not kept loses its role, but it is not told to leave while the recovered controller runs: its removal
shows `in progress` in `torngat member list`, then `failed` after ten minutes, and its node logs, once a minute,
`cannot act on this node's membership` (the end of its membership is not allowed yet). It drops its copy of the
store only after the recovered controller is restarted. To free the node sooner, run `torngatd member reset` on it
in the same way (both units stopped, no confirmation asked); it is then a plain node.

A former controller whose list of controllers names no other controller does not leave (it answers that it waits,
and is asked again): reset it by hand. A former controller the recovered controller cannot reach (another network, a
firewall on its peer port) is not told: two of them started together there form a cluster of their own with the same
keys until they are reset. If the other side removed the recovered controller while they were apart, it refuses
its calls: the recovered controller logs `the connection to an old voter closed before TLS` or `an old
voter refused this controller as removed` every minute and
does not stand down (once, it can also be a former controller that was stopping). Decide which side to keep and reset the controllers of the other by hand. A former controller of
an earlier version does not know the call (logged every minute): upgrade it, or reset it by hand. A restore does not
carry a recovery over: the restored cluster never calls the former controllers.

### A recovery refused

When a former controller refuses, the recovered controller stands down for good: it logs `the recovery of this store
was refused by the leader of the controllers it replaced`, writes `/var/lib/torngat-controller/recover.json` (phase `void`),
and, at each start, serves no store and no API: its control endpoint only sends nodes to that leader. Nothing it
accepted since the recovery is kept. Nodes that joined the cluster only after the recovery are unknown to the
cluster that refused it: join them to it again (a new join token). `torngatd recover-store` refuses on it. On that node, stop `torngatd`, run
`torngatd member reset` (type `yes`; on the controller you ran `torngatd init` on, it dials the leader that refused
unless you give `--controller`), then give it the role `controller` again on that cluster if it should be one.

### Grow back

Give the role `controller` to other nodes, one at a time ([More controllers](nodes.md#more-controllers)): with three
voters, the cluster tolerates the loss of one again.

### A recovery cut short

If `recover-store` stops part-way (a crash, a power cut, an error after you typed the confirmation), `torngatd` does
not start on that node, nor do the commands that change the store: they name `/var/lib/torngat-controller/recover.json`.
The node's status hints at it, `controller_refusal: recovery_cut_short` (`torngat node show <node>`), while the
controller program is not running; the agent and the node's own work go on. The status is the program's word, not
evidence: before you run anything, check on the node that `/var/lib/torngat-controller/recover.json` exists, or that
`journalctl -u torngat-controller` has the line `... was cut short on this node`. Then mask and stop the agent
(`systemctl mask --runtime torngatd`, then `systemctl stop torngatd torngat-controller`) and run
`torngatd recover-store` again with the same arguments; once it is done, `systemctl unmask --runtime torngatd`,
then `systemctl start torngatd`. If it was cut before it swapped the stores, that run throws
its copy away (and the directory it may have made for the store under `replaced/`), removes `recover.json` and
stops, the store as it was: run it once more to recover (it asks again). If
it was cut during the swap, it finishes it without asking anything. Do not remove `recover.json` or `store.new` by hand (but see
[Troubleshooting](troubleshooting.md) for a `recover.json` this release does not take).
