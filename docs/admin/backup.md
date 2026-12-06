# Back up and restore the cluster

A backup has the cluster's CA, its platform key and its store: nodes, projects, instances, volumes, wrapped volume keys.
It does **not** have the data on volumes, nor the admin token.

## Recovery code

`torngatd init` shows it once. It opens the backups, and only it does: the cluster cannot read the backups it made.

- Store it away from the cluster, and not with the backups. **Whoever has both a backup and the code controls the
  cluster.**
- Lost, or on a cluster that has none: stop `torngatd` (instances keep running) and make another. Earlier backups still need the old one. It is refused while `torngatd` runs.

  ```sh
  systemctl stop torngatd
  torngatd new-recovery-code
  systemctl start torngatd
  ```

A new code does not close old backups. If the old code leaked, destroy them; whoever could also change the store can bring
the old code back.

## Back up

On the controller, as root, while it runs. Use `umask 077`. Copy the file elsewhere, every day and after important changes:

```sh
curl -fsS --config <(printf 'header = "Authorization: Bearer %s"\n' "$(cat /var/lib/torngat/admin-token)") \
  --cacert /var/lib/torngat/identity/ca.pem --resolve api.torngat:8080:127.0.0.1 \
  -o torngat-backup https://api.torngat:8080/v1/platform/backup
```

The API is served with TLS only, for the name `api.torngat`: `--resolve` sends that name to the controller's
loopback listener, and `--cacert` checks it against the cluster's CA.

A backup opens only whole and unchanged. Test restoring from time to time, on a machine with no network.

## Restore

1. Make sure that the old controller is off and never comes back: two at once corrupt the cluster.
   If it was stolen, do not restore: its disk may hold the CA and platform keys. Reinstall.
2. [Install](install.md) a node up to sealing it, with the **old controller's address**, and the new disks or the old ones with the volumes.
3. Check the backup's date when asked, then go on:

   ```sh
   torngatd restore --backup torngat-backup
   systemctl start torngatd
   ```

If it fails halfway, remove what it made in `/var/lib/torngat` before trying again: a restore that stopped part-way
(also one that was refused after it started writing) leaves a data directory that it will not run over.

The controller keeps its name, and gets a new identity, a new admin token and new certificates for its endpoints and
its API (the backup holds the cluster's CA, not those keys). Clients keep the same CA file. Other nodes connect again
by themselves, because the cluster's certificate authority is the backup's. A restored controller is a new cluster:
its store gets a new cluster identity, which the controller keeps for good.

The cluster is then as it was at the backup:

- **Instances made since then are stopped and removed** from their nodes, by each node itself, when it first connects
  to the restored controller (its log says, for each: `the controller does not want this instance here: it is
  stopped and removed, its disks stay`). Their console logs and UEFI variables go with them. Their disks are never
  deleted: they stay on the node, closed, and cannot be read without their keys (gone with the restore); the node
  reports them in their pool's message as volumes the platform does not know, until you remove them or restore a later
  backup that has them. Until a node connects, its instances made since then keep running, and their network
  addresses, free in the restored controller, can be given to new instances. Instances deleted since then start again.
  Use the latest backup.
- Volumes made since then are unknown, and their keys are gone: their data is lost.
- A node that joined since then must join again: on it, stop `torngatd`, remove `node.json` and `identity` from
  `/var/lib/torngat`, and use a new token. One that was removed since then is accepted again.
- The keys of volumes deleted since then come back. Delete old backups that you no longer need.
- Join tokens do not come back: make new ones.
- Settings are those of then, such as whether nodes need a TPM, and which TPM makers' certificates are trusted.
- Memberships of the controllers' store ([Standby controllers](nodes.md#standby-controllers)): the restored
  controller stays member 1, now for its new identity. It keeps the peer address it had, unless you give
  `torngatd restore --peer-address <ip>[:<port>]` (a machine with another address), which also becomes the node's own
  `spec.peer_address`; restore prints which address it has. A backup made by a version without memberships gets member
  1 without a peer address unless you give one; set it once later otherwise.
- Standby controllers of then: you choose which ones the restored cluster keeps, by name, with
  `--keep-standby <node>` (once per standby). A standby removed since the backup was made is then not let back in by
  the restore. Restore prints every standby the backup has, kept or not. Before it writes anything, it refuses a name
  that is not one of them, a name whose node no longer holds the role `standby-controller` in the backup (give it the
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
  systemctl stop torngatd
  torngatd member reset
  systemctl start torngatd
  ```

  A kept one then joins the restored cluster and receives a whole new copy. A kept standby that does not pass those
  checks gets no new membership until it does: the controller's log says why (`a node holds the role
  standby-controller but cannot become a member now`); fix the cause, or take its role away. Memberships that were
  being taken away stay so, and end by themselves.

  ```sh
  torngatd restore --backup torngat-backup --keep-standby n2 --keep-standby n3
  ```
- Controller members of then (nodes given the role `controller` that do not vote, see
  [More controllers](nodes.md#more-controllers)): none is kept. Their copy of the store and the keys they may have been
  given are of the old cluster. Each membership ends (`removed`), and every node other than the restored one loses its
  role `controller`, whatever its membership. Restore prints them all, and you cannot name one to keep
  (`--keep-standby` refuses it). On each such node, clear it, which also deletes the two keys it may hold:

  ```sh
  systemctl stop torngatd
  torngatd member reset
  systemctl start torngatd
  ```

  Then give it the role `controller` again if it should be a controller of the restored cluster: it becomes a new
  member and takes the restored cluster's keys once, as the first time.
- A backup made by an earlier version is refused before anything is written.
- A backup whose memberships are not one voting controller, member 1, of the controller being restored, is refused
  before anything is written: a backup of several voting controllers is restored in a later version.
