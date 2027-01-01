# Storage for instances

The image contains the tools. Pools, volume types and volumes are described in the API, and nodes look
after them ([on the node](#on-the-node)). LVM and ZFS pools work; on a node whose image was built without ZFS,
ZFS pools show `no storage driver on this node`.

| | LVM | ZFS |
|---|---|---|
| In the image | always | only when built with `build.sh --zfs` |
| Detects corrupted data | no | yes |
| Repairs it | no | with a mirror or RAID-Z |
| Volume sizes | multiples of the group's extent size (4 MiB by default) | multiples of 16 KiB |

Use disks of their own: the system disk is all used by the image.

## Nothing is opened by itself

A disk is not used just because it is attached:

- **LVM** only looks at disks listed in `/etc/lvm/devices/system.devices`, which starts empty. `vgcreate`
  adds to it. Use disks with a serial number: LVM finds others by what is written on them, so a copy could
  be taken for the original. A volume group made elsewhere is invisible until you run `lvm lvmdevices --adddev <disk>`.
  The list is on the root file system: after the root is made anew, add the disks again.
- **LVM volumes** are not activated at boot: `vgchange -ay <group>`.
- **ZFS pools** are not imported or mounted at boot. `torngatd` imports a pool that the API names when it needs it
  (`zpool import -N -d /dev/disk/by-id`, no cache file, never `-f`): make pools on disks that have a link there. A pool
  that was not exported and that another machine had, or that this one had before its root was made anew, is not
  imported: check first that no other machine uses it (two at once destroy it), then `zpool import -N -f <pool>` once by
  hand. The ZFS host ID (`/etc/hostid`) is on the root file system too, and a random new one is made when the file is
  missing: after the root is made anew, the node's pools look like another machine's until you import them as above. A
  pool on the platform's own volumes (a guest can write one inside its disk) is never used.

## Build an image with ZFS

```sh
sudo image/build.sh --dev --zfs --keys /root/torngat-keys --torngatd target/release/torngatd \
  --formulas target/release/torngat-formulas --pages target/pages/torngat-pages.tar \
  --authorized-keys ~/.ssh/id_ed25519.pub
```

[Build the two programs and the pages first](../../image/README.md#build).

This is a lab image, signed with development keys. With `--zfs` the keys must be in a directory that
only root can change, up to `/` (not `image/keys` in your checkout): see
[Signing keys](../../image/README.md#signing-keys). A release build takes the release keys instead: see
[release signing keys](changes.md#release-signing-keys).

It downloads the ZFS source from Debian, compiles it for the image's kernel, and signs the modules with
the image key. It takes a few minutes more.

With Secure Boot the kernel loads only signed modules, but on an image with ZFS not only those signed
with the image key: a module signed by any certificate in the firmware's Secure Boot list (`db`) loads
too. On an image without ZFS a firmware setting (the EFI variable `MokIgnoreDB`) makes the kernel
ignore that list, for modules and for extension signatures; an image with ZFS cannot use it, because
the image key is in that list too.

On a machine that ran an image without ZFS before, ZFS does not load at the first boot of an image
with ZFS: the image without ZFS left a firmware setting (the EFI variable `MokIgnoreDB`) that keeps the
kernel from trusting that list, and so the image key, for modules. That boot removes it (`journalctl -u systemd-sysext`
says "MokIgnoreDB removed"): reboot once more before you use ZFS. An older image with ZFS, from before
images took care of this, does not remove it, and ZFS stays off there. On such a node, remove it, then
reboot:

```sh
v=/sys/firmware/efi/efivars/MokIgnoreDB-605dab50-e046-4300-abb6-3dd810dd8b23
chattr -i "$v" && rm "$v"
```

- **Do not give such an image to others without legal advice.** The licenses of ZFS and Linux may not allow
  distributing the compiled module. Torngat distributes only the instructions to build it.
- Whoever has the image key can load code into the kernel of your machines. On machines running an
  image with ZFS, so can whoever has the key of any certificate in the firmware's Secure Boot list.
- ZFS is compiled by the user who runs `sudo`, in a user namespace, so that it cannot read the keys: run it from a
  normal user with no copy of the keys, subordinate IDs in `/etc/subuid` and `/etc/subgid`, and Debian's `uidmap` package. It can read and
  change that user's own files: for releases, use a separate user, on a machine or VM for nothing else.
- Every update of the image must be built with `--zfs` again, or the pools cannot be opened.

## Pools and volume types

You make the volume group or ZFS pool by hand. Torngat uses it and never creates or erases one.

| | Who | What |
|---|---|---|
| Storage pool | admin | one volume group or ZFS pool on one node |
| Volume type | admin | a name that tenants choose, and the pools behind it |
| Volume | tenant | a type and a size |

```
POST /v1/platform/storagePools?storage_pool_id=n1-data
{"spec": {"node": "n1", "driver": "lvm", "source": "data"}}

POST /v1/platform/volumeTypes?volume_type_id=fast
{"spec": {"pools": ["n1-data"], "description": "local disks"}}
```

- Every customer reads a volume type's name, `description` and `limits`, and a platform image's name, `description` and
  size, in the [catalog](../user/README.md#what-the-platform-offers): write nothing there that they should not read. They
  do not read the pools, an image's URL or checksum, nor any labels.
- `source` is the name of the volume group or pool: lowercase letters, digits, `-` and `_`.
- The node, driver and source of a pool cannot change. `"unschedulable": true` stops new volumes.
- A pool that holds volumes or is in a type cannot be deleted. A pool holds at most 1024 volumes.
- A type cannot be deleted while a volume, an image or an instance's boot disk uses it, also a boot disk that is not made
  yet because its image is still being imported. The answer then names one such instance.
- While a type is deleted it shows `metadata.delete_time` (`torngat volume-type list`: `deleting`), and creating
  anything of it is refused. If the delete is cut short (a controller that stops), the type stays so: send the delete
  again. It then ends, or, when something uses the type, is refused and the type can be used again.
- Space is never promised twice: a volume takes its full size from the pool, plus 16 MiB for encryption.
- Deleting a pool waits until its node removed its mark from the storage, and until no volume type lists it. If the node is lost,
  or no longer sees the volume group (its disks missing), the pool stays in deletion: there is no way to force it yet.
- The node opens an instance's volumes before starting it, and hands QEMU the open devices: QEMU itself cannot open any
  device but `/dev/kvm`. An instance waits (`starting`) until all its volumes are open.
- A volume gets its node when an instance first uses it (an image's, when the image gets its node). An instance's boot disk is a volume `<instance>-boot`
  whose `status.owner` names the instance; it is deleted once the instance is gone (not while it is `deleting`) unless the
  instance keeps it.
- A node opens a volume only once the controller granted it to that node, for one instance or image.
  [`torngat placement volumes -o json`](cli.md#where-instances-volumes-and-images-are) shows it: `grants` is which node may
  open it, for what, and `ending` once it must close it; `open` is whether it is open. The volume goes to another instance
  only once its node closed it and said so, so that two never have it at once. If its node is lost or does not answer, it
  stays with its instance: there is no time limit after which it is given away. An instance being deleted
  (`deleting`) keeps its volumes until its node has stopped it and closed them.

### Disk limits

A volume type can limit what each of its disks does, in IOPS and bytes per second:

```
PATCH /v1/platform/volumeTypes/fast
{"spec": {"limits": {
  "iops": {"per_gib": 3, "min": 300, "max": 16000},
  "write_bytes_per_sec": {"value": 262144000},
  "burst": {"factor": 3, "seconds": 60}}}}
```

- The limits are `iops`, `read_iops`, `write_iops`, `bytes_per_sec`, `read_bytes_per_sec` and `write_bytes_per_sec`.
  A kind is limited in total (`iops`) or for reads and writes apart (`read_iops`, `write_iops`), not both.
- Each is `{"value": N}`, the same for every disk, or `{"per_gib": N}`, by the volume's size, with an optional `min`
  and `max`. Every number is 1 to 10^10.
- A change leaves the limits it does not name. `null` removes one: `{"spec": {"limits": {"iops": null, "burst": null}}}`.
  To go from one form to the other, remove what the first had:
  `{"spec": {"limits": {"iops": {"value": 500, "per_gib": null, "min": null, "max": null}}}}`.
- With `burst`, a disk may go `factor` (2 to 10) times faster than each of its limits for `seconds` (1 to 3600), after
  it was below them for a while. A disk whose limits were just set (at start, after a change, or when the node's agent
  restarted) may burst at once.
- Changes apply to running instances at once, without a restart; growing a volume raises its `per_gib` limits too.
  No `limits`: no limit.
- The node applies them in QEMU (`block_set_io_throttle`), per disk: an instance with 4 disks gets 4 times a disk's
  limits. At start they are set before the guest runs (the start fails otherwise); a disk added while it runs gets them
  right after it is plugged in, and if QEMU refuses, the node tries again (the instance's `status.message` says so).
- A disk whose type the node does not know waits (`waiting for the limits of volume ...`). Nodes are sent a type's name
  and limits, not its pools. The controller and the nodes are updated together
  ([changes](changes.md#controller-and-nodes-are-updated-together-the-sync-protocol-breaking)).

What a pool's `status` says:

| Field | Meaning |
|---|---|
| `claimed` | the node was asked to mark the storage as this pool's |
| `ready` | the node found it and marked it; volumes may go there |
| `capacity_bytes` | what volumes may use in total, as the node reported it |
| `reservations` | space promised to each volume, by uid (only when reading one pool) |
| `health` | the storage's health, as the node last saw it (below) |

### Health and scrubs

The node looks at each pool every 10 s and reports `status.health`:

| Field | Meaning |
|---|---|
| `state` | `healthy`; `degraded` (works, with less redundancy or with errors); `faulted` (lost devices or data); `unknown` (not ready, or not looked at yet) |
| `read_errors`, `write_errors`, `checksum_errors` | over all the pool's devices, since they were opened or the counts cleared (`zpool clear`) |
| `scan` | a `scrub` or `resilver` in progress, with its `percent` |
| `last_scrub_time`, `last_scrub_errors` | when the last scrub that ran to the end ended, and the errors it found |
| `message` | why it is not healthy, e.g. `1 device(s) not online` |

- No new volumes go to a `faulted` pool; those already there are left alone. A `degraded` pool still takes volumes:
  replace the device (`zpool replace`) and the pool goes back to `healthy` once resilvered.
- ZFS: from `zpool status`. A pool is `degraded` when a device is not online, when a device counted errors, or when
  data is lost (`zpool status -v` lists the files); `faulted` when the pool is suspended or unavailable.
- LVM: a volume group with a missing physical volume is `faulted`: the volumes on that device are lost, and LVM changes
  nothing else in the group until it is back or removed (`vgreduce --removemissing`). LVM itself reports no errors or
  scrubs. A group on md arrays gets their health ([below](#md-raid)): `degraded` with a member missing, `faulted` when an
  array stopped or one without redundancy lost a device; `read_errors` are the read errors md corrected (md keeps them
  for the life of the member: they do not change the state); a rebuild is shown as a `resilver`, a check as a `scrub`.
- The node starts a scrub of a ZFS pool, or a check of the md arrays under an LVM pool, every `scrub_interval_days` (30 by default; `0`: never), counted from the end of the
  last one. A pool never scrubbed is scrubbed when the node first sees it. No scrub starts while a scrub or resilver
  runs, or on a `faulted` pool. A scrub reads everything and slows the pool's volumes down while it runs: pause it with
  `zpool scrub -p` (the node does not resume it), or set the interval to `0`. A scrub that the node started and that
  you cancel (`zpool scrub -s`) is started again an interval later, or when the node restarts. One that cannot start
  is tried again an hour later. If you scrub on your own schedule
  (`zfs-scrub-monthly@.timer`, cron), set `0` here.

```
PATCH /v1/platform/storagePools/n1-tank
{"spec": {"scrub_interval_days": 7}}
```

A volume's `status.phase`: `pending` (no pool yet), `placing`, `placed` (has space), `ready` (exists on the node), `deleting`.
Growing a volume first reserves the space; if there is none, it waits.

## Images

Platform images are for every project; projects can import their own (see the [user guide](../user/README.md#images)).

```
POST /v1/platform/images?image_id=debian-13
{"spec": {"source": {"url": "https://cloud.example/debian-13-genericcloud-amd64.qcow2",
                     "checksum": {"sha512": "<128 hex digits>"}},
          "volume_type": "fast"}}
```

- Customers see it in the catalog once it is ready, and no longer once you delete it.
- An image is imported on one node: the controller picks the live node with the most room in a pool of the image's volume
  type (shown by [`torngat placement images`](cli.md#where-instances-volumes-and-images-are)). That node downloads it into the volume `<image>-staging`, the size of the download,
  and copies it into the volume `<image>-image`, the size of its disk. Both are volumes of the image's scope (platform
  images have platform volumes) with `status.owner.image`, and take space like any volume. The staging volume is deleted
  once the image is ready, or failed.
- Uploads are kept on the controller, those of platform images and of the projects of `system` in
  `/var/lib/torngat-controller-platform/uploads/<image uid>/`, those of customers' projects in `/var/lib/torngat-controller-tenant/uploads/<image uid>/`: leave room there
  ([how much](#room-for-uploads)). Every controller removes the upload data it holds within two minutes once the image is
  deleted, imported or failed; a controller that was stopped or cut off from the others does so within two minutes of
  following a leader again. An upload in which nothing changed for a day is removed
  if it is not finished; while its project is [suspended](organizations.md#suspend-a-customer) it is kept. A finished upload whose image stays pending
  (no node with room for it) is kept until the image is deleted. The image's node reads the upload from the controller
  over its mTLS connection, and checks the checksum again. Each node reads at most one project upload (of all projects)
  and one platform upload at a time, in the order they came; the others wait, and their message says so. A read that
  is cut, or for which the controller is too busy, goes on where it was after a wait of up to a minute (from the start when the
  node had to connect to its controller again), and the image's message says why; the image fails after 30 minutes
  on one connection to the controller without a new byte, or a day in all. With more than one controller, uploads need
  shared storage (not done yet): send all the parts of an upload to the same controller. An upload is kept by the controller that led
  when it was sent: if leadership moves before the image is imported, the import fails ("the upload could not be read"; when
  the node was already reading it, only if the first controller does not lead again before the node was connected to the new one for 30
  minutes, or a day passed in all)
  and the image must be uploaded again. The parts already sent stay on the controller that took them while the image is
  pending.
- A volume type that an image uses cannot be deleted.
- A boot disk made from an image goes on the image's node (`status.fill` names the image;
  [`torngat placement`](cli.md#where-instances-volumes-and-images-are) shows the nodes), and that node
  copies the image into it at its first use, with `qemu-img` in the same sandbox, before the instance starts
  (`status.filled`). Copies across nodes come later: an instance from an image runs on the image's node.
- Deleting an image deletes its volumes first; the image goes once they are gone.
- The node checks the download against its checksum as it writes it, tells qcow2 from raw by its first bytes, and copies
  it with `qemu-img` (only qcow2 images are read by `qemu-img` before that, to find their size). qcow2 images with a backing
  file or a data file are refused. `qemu-img` runs in a unit of its own, `torngat-image-<uid>` in
  `torngat-images.slice`: no network, no capabilities, a user of its own, an empty `/run` (so none of the
  node's sockets there, the name resolver's for one), and no device but the two volumes (the download read-only).
- Downloads reach public addresses only: never loopback, link-local (cloud metadata), private or shared (CGNAT) ones, at
  every redirect. The node trusts the certificate authorities of its system store.
- An import with no progress for 15 minutes fails (its node is gone, or it has no room): delete the image and make it again.

```
PUT /v1/platform/settings/images
{"max_image_gib": 64, "platform_private_sources": false}
```

- `max_image_gib`: the largest download and the largest disk of an image (default 64).
- `platform_private_sources`: platform images may come from private and shared addresses, such as a mirror on your network.
  Project images never do. Loopback and link-local addresses are never reached. Add the mirror's certificate authority to
  the nodes' system store if it is your own.

### Room for uploads

Uploads share the controller's disk with the cluster's store, which stops without room. So they leave a fifth of the disk
free (at least 5 GiB, at most 50), whatever else fills it, and one organization's uploads take at most half of what is above
that when it is the only one, less when others upload too. An upload takes its size once: finishing it copies nothing.

So the largest image that a project can upload is half of what is above the part left free, with nobody else uploading,
whatever `max_image_gib` says. A larger one is imported by its URL, which takes nothing of a controller's disk. Examples (a
root file system also keeps a twentieth for `root`):

| Root file system | In use | Left free | Largest image of a project |
|---|---|---|---|
| 20 GiB | 5 GiB | 5 GiB | about 4 GiB |
| 40 GiB | 5 GiB | 8 GiB | about 12 GiB |
| 100 GiB | 10 GiB | 20 GiB | about 32 GiB |
| 500 GiB | 20 GiB | 50 GiB | about 200 GiB |

- A disk of 5 GiB or less takes no upload.
- A part that finds no room is answered `429` with the reason `UPLOADS_FULL` or `ORGANIZATION_UPLOADS_FULL`:
  [what to do](troubleshooting.md#uploads-are-refused). `upload:finish` is never refused for want of room.
- At most 32 parts are written at once, 4 of them of one organization, and an organization finishes one upload at a time and
  all together 4, as that reads all of it.
- None of this can be set.

## On the node

- The node marks the volume group (a tag) or ZFS pool (the property `torngat:pool` on its root dataset) as this pool of
  this cluster. Storage that carries another mark is refused. Deleting the pool removes the mark once its volumes are
  gone.
- LVM volumes are logical volumes `torngat-<uid>`; ZFS volumes are zvols `<pool>/torngat-<uid>`, each with the pool's
  mark set on it. Nothing else in the group or pool is touched: other volumes, datasets and their space are yours (and
  not counted as the pool's capacity).
- ZFS volumes are thick (their space is reserved, like LVM's), with `sync=standard`, no compression (they hold encrypted
  data), only metadata cached (the guest caches its data), 16 KiB blocks and `volmode=dev` (the host does not look for
  partitions in them). Do not change these. Snapshots are not supported yet: a volume with snapshots (yours, or a tool's
  such as `zfs-auto-snapshot`) is not deleted until they are removed, since they would keep its encryption header.
- Deleting a volume overwrites its encryption header first. On ZFS the old header stays on the disks until its space is
  reused (copy on write), and is no use without the volume's key, which is destroyed with the volume.
- A ZFS pool's capacity leaves out what ZFS needs on top of each volume (metadata; parity padding on RAID-Z), estimated
  from the volumes already there.
- A volume is made on the node once it has space, and grown when its size grows. It is encrypted (LUKS2) when an
  instance first uses it, and only if the start of the device is blank: something else there is never
  formatted over, and a volume opened once (`formatted`) is never formatted again (its `message` says so).
- The node records that it starts a volume's first format (`format_started`) before it begins: the first start of a
  volume takes one more round with the controller (its `message` says it waits for the format record until then).
  When the node next uses a volume with the record that was never reported opened, it opens it first: a complete
  format is kept. One that does not open is wiped and done again only if its encryption header has no key slot and
  its first 16 MiB hold nothing else than zeros, header copies and random-looking blocks (a format cut by a power
  loss or a killed daemon: it never held data); otherwise the volume's `message` gives the error ("has a key slot,
  or cannot be judged") and nothing is wiped. A power loss during the format can also leave this error (a torn block
  where the format was writing): a known limit, which keeps the volume rather than risk wiping data. Such a volume
  is never wiped automatically: look at the device by hand on the node, on a copy of its first 16 MiB (cryptsetup
  may rewrite a damaged header even when asked only to read it) and, if it held nothing (for a volume that was never
  reported `formatted`, nothing was written to it), have its customer delete the volume (one of `system`: you). A volume with the record whose key is gone
  (a restore from a backup that lacks it) is left alone with the error "the volume's key is gone". A volume being
  formatted is deleted, detached or grown only once its format ended; until then its `message` says it waits for the
  format to end, and its size stays as it was.
- Stopping or restarting `torngatd` waits for a running format to end (seconds) instead of cutting it. The unit
  signals only the daemon (`KillMode=mixed`): the other tools still running when the daemon exits (`lvm`, `zfs`,
  `ovs-vsctl`, `cryptsetup`, ...) are killed, as in a crash of the daemon.
- What an instance sees is open, as `/dev/mapper/torngat-vol-<uid>`, only while an instance on that node uses it. The host
  does not look inside it: no file system type, label or uuid in `udev`, nothing in `/dev/disk/by-*`, nothing
  activated or assembled from it. Do not open, mount or scan it by hand: the content is the tenant's.
- The node asks for a volume's key each time it opens or grows it, and forgets it right after. A key that was refused is
  asked for again after 5 s, then up to 5 min.
- Volumes on the storage that the platform does not know are never deleted: the pool's `message` counts them. Look
  at them by hand.

### LVM

- Make the volume group by hand (`vgcreate data /dev/disk/by-id/...`) and give its name as the pool's `source`.
- The node marks it with the tag `torngat:<cluster>:<pool>` (`vgs -o vg_tags`). Its volumes are thick logical volumes
  named `torngat-<uid>`, with the same tag. Torngat never changes anything else in the group: other logical
  volumes may stay there, and their size is left out of the pool's capacity.
- The allocation unit is the group's extent size; volume sizes are rounded up to it.
- A new volume has its first and last 16 MiB zeroed; the rest may hold old data, which the instance only sees
  encrypted. `torngat-zeroing` marks one whose creation is not finished yet: the node finishes it.
- A volume is active only while it is in use. Deleting it overwrites its first 16 MiB, discards its blocks where
  the disks can, then removes it. Deactivating, and so deleting, fails while something has it open.

### md RAID

LVM itself makes no RAID here: put the volume group on md arrays for redundancy.

```
mdadm --create /dev/md/data --level=1 --raid-devices=2 /dev/disk/by-id/nvme-A /dev/disk/by-id/nvme-B
mdadm --detail --scan >>/etc/mdadm/mdadm.conf
vgcreate data /dev/md/data
```

- Only the arrays listed in `/etc/mdadm/mdadm.conf` are assembled, at boot (`torngat-md-assemble.service`), from disks
  only (`DEVICE /dev/disk/by-id/*`, `AUTO -all`). Nothing is assembled because a disk appears: after adding one, run
  `mdadm --assemble --scan`. An array missing a member starts degraded, and a member that shows up later is not
  added back by itself (`mdadm /dev/md/data --re-add ...`). Members need a link in `/dev/disk/by-id` (a disk without a
  serial number has none). A listed array that cannot be assembled fails `torngat-md-assemble.service`.
- A group on an array that has a decrypted volume of an instance (`torngat-vol-*`) or a zvol under it is refused,
  however the array was assembled: an instance can write an md superblock inside its volume.
- The node checks the redundant arrays (RAID 1, 4, 5, 6, 10) every `scrub_interval_days` (`torngat-md-check@mdN.service`,
  as `mdadm --action=check`), only when they are complete and idle. md keeps no time of the last check: the node
  notes when it saw one end, and the pool's `last_scrub_errors` is md's `mismatch_cnt`. A check that you stop
  (`echo idle > /sys/block/mdN/md/sync_action`) counts as done. mdadm's own checks (`mdcheck`) and monitor
  (`mdmonitor`) are not in the image. A degraded or rebuilding array is not checked; the node tries again an hour later.
- Replace a failed member with `mdadm /dev/md/data --remove ...` and `--add ...`: the pool is `degraded` until rebuilt.
- RAID 0 and linear arrays work, without redundancy: a lost member makes the pool `faulted`.

`torngatd run --fake-storage DIR` is for tests only: every pool is a directory under `DIR`, volumes are files
attached as loop devices, and nothing keeps the file system from filling up. It does not run under the node
daemon's unit on a release image (its AppArmor profile allows no loop device); from a root shell it does.

## Volume keys

Each volume is encrypted with its own key. Keys are made and kept by the controller, encrypted under a key
for each project, itself encrypted under the **platform key**: `/var/lib/torngat-controller/keys/platform.key`.
A project's key belongs to that project, known by its `uid`: a project made later under the same name has another one.

- A node gets a volume's key only while it is enrolled, the volume is on it and granted to it: an instance
  there uses it, or the volume is an image's that this node imports now, or that it copies into a boot disk. The controller logs `volume key given`. A node must ask again after a reboot.
- A removed node gets no key ([remove a node](nodes.md#remove-a-node)). A node cannot be removed while it has pools or
  instances (a lost or stolen one: later); it is only given the keys of volumes on it that an instance uses.
- A minute or so after a volume is gone, its key is destroyed: the platform does not give it out again, except after
  a restore, or a recovery of the store, from a copy that still has the key. It is not erased.
  Its encrypted copy stays, with no time bound, in the store's own log, snapshots and old files on every controller, one
  that is behind or was removed too, and in every backup made before; reading it takes the platform key, or
  for a backup the recovery code. How long you keep backups is your rule to set.
- **If the platform key is lost, every volume is lost.** `torngatd` then refuses to start rather than make another.
  [Back it up](backup.md).

### Many volumes disappeared

The controller log (`journalctl -u torngat-controller`) of the controller that leads says `the records of many volumes are
gone: their keys were destroyed`, with `volumes=` and their number, when 10 or more volumes disappeared from the cluster
at once without being deleted. The line comes once, after the keys are destroyed: it stops nothing. The number is the
least there were: a controller that stopped or lost its connection at that moment may have missed some. Look at once:

1. **Do not stop, restart or delete an instance that still runs, nor restart its node; do not shut it
   down from inside either.** It keeps its disks open and
   works as before, but a disk that is closed once cannot be opened again. Copy its data out from inside the instance
   first. An instance that lost its boot disk's record gets a new boot disk, without your data, and starts from that one
   once it was stopped.
2. **Keep several earlier backups**, not only the last, and copy them to another place. Stop whatever removes or replaces
   old backups. The volumes disappeared up to a minute before the line, longer if no controller led for a while. A
   backup made in between has the keys but not the volumes: after its restore the keys are destroyed again.
3. Do not delete the pools of these volumes, and do not install their nodes again or clear their disks. The disks are
   still there, whole. Only their keys are gone, and the backup has them.
4. Find out what happened before you restore: somebody may still have access. The log has one line `volume key destroyed`
   for each volume, with its `uid` after `keys/volumes/`. If you cannot explain it, treat the controllers as broken into.
5. [Restore](backup.md#restore) a backup made before the volumes disappeared: check its time, and leave a margin of some
   minutes before the line, more if you do not know when they disappeared. It brings back the volumes that it holds,
   and takes the whole cluster back to the time of the backup.

A volume that was deleted in the ordinary way does not come back like this: its node has overwritten the disk's encryption
header, and no backup of the cluster holds that. Only a copy of the data made from inside the instance helps then.
