# Back up and restore the cluster

A backup has the cluster's CA, its platform key and its store: nodes, projects, instances, volumes, wrapped volume keys.
It does **not** have the data on volumes, nor the admin token (only what checks it).

## Recovery code

`torngatd init` shows it once. It opens the backups, and only it does: the cluster cannot read the backups it made.

- Store it away from the cluster, and not with the backups. **Whoever has both a backup and the code controls the
  cluster.**
- Lost, or on a cluster that has none: stop `torngatd` (instances keep running) and make another. Earlier backups still need the old one.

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

The controller keeps its name and its admin token, and gets a new identity and new certificates for its endpoints
and its API (the backup holds the cluster's CA, not those keys). The admin token is the one `torngatd init` made, and
the restored machine has no copy of it: copy yours to `/var/lib/torngat/admin-token` (mode 0600, readable by root
only) for the CLI's default, or give it with `--token-file`. Clients keep the same CA file. Other nodes connect again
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
  `torngatd restore --peer-address <ip>[:<port>]` (a machine with another address); restore prints which address it
  has. A backup made by a version without memberships gets member 1 without a peer address unless you give one; set it
  once later otherwise. The other memberships of then (standby controllers) are on their way out (`removing`): the
  restored cluster is a new one, and those nodes hold the old one's state. They keep that copy, and their peer
  listener, until cleared: see [Standby controllers](nodes.md#when-a-member-was-away). Taken-away memberships stay as
  they were.
- A backup made by an earlier version, which does not carry the admin token's check and the TPM makers'
  certificates, is refused before anything is written.
- A backup whose memberships are not one controller, member 1, of the controller being restored, a voter, is refused
  before anything is written (a backup of several controllers: their restore comes in a later version).
