# Updates and changes

Does a sealed node still boot by itself afterwards?

| Change | Boots by itself |
|---|---|
| Platform extension (`torngat-install-extension FILE`), no reboot needed | yes |
| New kernel, initrd, command line or boot loader signed with the same keys | yes (but there is no tool to update the image in place yet: writing a new image to the disk **erases the node**) |
| Firmware update | usually |
| Instances, networks, disks other than the system disk | yes |
| Revocation list (`dbx`) or other Secure Boot key update, from the firmware or a tool | **no** |
| Secure Boot turned off | **no** |
| Option ROM turned on or off, or a card with one added or removed | **may not** |
| TPM cleared or replaced, mainboard replaced, disk moved | **no** |
| New image signed with another Secure Boot key or PCR policy key | **no** |

For **no** and **may not**:

1. Have the recovery key and the console ready. Do one node at a time.
2. Make the change, reboot, type the recovery key.
3. `torngat-seal-root --reseal`, and reboot to check.

A TPM that was cleared or replaced, or a disk moved to another machine, also loses the node's identity: join
it again, under a new name. On a controller, [restore](backup.md) a backup.

Keep the signing keys safe and backed up. Who has them can make an image that unlocks every
node; without them no update can be made.

## A node that joins has no role (breaking)

Until now every node that joined got the role `compute` and instances were placed on it at once. Now a node that
joins has no role, and no instance is placed on it (it still receives image imports, and volumes and their keys on a
storage pool you created on it) until you run `torngat node set-roles <node> compute` (see
[Roles](nodes.md#roles)). Nodes already in the cluster keep their roles. `torngatd init` gives the first node
`controller` and `compute` unless you choose with `--roles`. Removing `compute` from a node is refused while
instances are assigned to it (draining does not exist yet).

Going back to the previous version: nodes that joined under this one keep no role, and that version has no command to
give one (remove and join them again, or upgrade again); a cluster made with `init --roles controller` cannot run
instances on its first node under the previous version.

## A node's target host version

A node's spec has a new optional field, `host_version`: the host image version the node is meant to run, set with
`torngat node set-host-version <node> <version>` (`none` clears it; see [Target host version](nodes.md#target-host-version)). In the API, a `PATCH` of a node that has a
target and leaves `host_version` out is refused; `"host_version": ""` (with the etag) clears it.
`torngat node list` has a new column, `TARGET`, beside `OS`. **In this version it has no effect beyond being shown:**
nothing installs it, and the command that writes a new image to a node and will accept only this version comes next.

Going back to the previous version: an older controller does not know the field and drops it from a node's record
the next time that node registers, so a target set under this version is lost and must be set again after the
return. Nothing acts on the target in this version, so there is nothing else to undo. The same happens while a
cluster is being updated: until every controller and API server runs this version, an older one can clear a target
without saying so. Set targets after the update is complete, and check them with `torngat node list`.

## Two copies of the operating system

The system disk holds two copies of the operating system: the one that runs, and room for another
version next to it. A new version is tried once. If it does not come up healthy without asking for
anything (the disk unlocked by the TPM, the platform running, and on a node that is set up `torngatd`
running), or has not finished starting in time (15 minutes to unlock the disk, then 20 minutes for
the rest), the node restarts into the previous version by itself, without the recovery key prompt.
A good version can also be sent back this way, when a disk check at boot or a slow start (many
disks, a slow network) takes longer than that.
A node also restarts by itself 30 seconds after a kernel crash, and, with a hardware watchdog, when
its kernel hangs.

To see whether a new version was kept, look at the node's last host update ([below](#a-nodes-host-image-and-last-update)):
after a fallback, `torngat node list` shows `FAILED <version>` in its `HOST UPDATE` column, and the node reports the
previous version as its `OS`. Today, a new version can only be installed by
writing a new image to the disk, which erases the node (see the table above).

A node installed from an image of an earlier version has one copy only. Reinstall it once, which
erases it: back up first, and on a controller see [backups](backup.md).

## Which version runs

Versions are `year.release-of-the-year.revision` (the first is `2026.1.0`), and each release has a name. Every
part of one build reports the same two values:

| What | How | Shows |
|---|---|---|
| The CLI | `torngat --version`, or `torngat version` | `2026.1.0 (unnamed)`, or a table |
| The controller's API | `torngat version`, or `torngat api GET /v1/version` | `{"version": "2026.1.0", "name": "..."}` |
| A node's daemon | `torngatd --version` on the node | `2026.1.0 (unnamed)` |
| A node's agent, as the controller knows it | `torngat node list` (`AGENT VERSION`), `torngat node get NAME` | the bare version |
| A node's image and platform extension, as the controller knows them | `torngat node list` (`OS`, `PLATFORM`), `torngat node get NAME` (`status.host`) | the bare version (see [below](#a-nodes-host-image-and-last-update)) |
| A node's image | `hostnamectl`, or `/etc/os-release` on the node | `PRETTY_NAME="Torngat 2026.1.0 unnamed (Debian ...)"`, and `TORNGAT_RELEASE_NAME=` |

The release name is 1 to 32 ASCII characters: letters, digits, `.`, `_` or `-`, the first a letter or a digit
(no spaces, no accented letters). The build refuses any other, in the API crate and in the image build alike.

The image's version is also in the name of its file, `torngat_<version>.raw`. A node whose agent version differs
from the controller's has not been updated with it.

### A node's host image and last update

Each node reports what its system disk holds and how its last update of the operating system went. The controller
checks the form of what the node says and shows it; it never acts on it.

**What you may conclude from it.** These columns help you notice a node whose update failed, or one that runs another
version than its neighbours. They are what the node says about itself: they prove nothing about what it runs. Do not
use them to decide that a node is patched, up to date or trustworthy. Nothing establishes today which version a node
runs: its sealed root disk unlocks by itself only for an image signed with your keys (any such version), and the TPM
attestation done when it joins proves its key, not what it runs.

```sh
torngat node list
```

```
NAME  PHASE   ROLES    AGENT VERSION  OS        TARGET    PLATFORM  HOST UPDATE               SCHEDULABLE  CERTIFICATE EXPIRES
n1    active  compute  2026.1.1       2026.1.0  -         2026.1.1  FAILED 2026.2.0           yes          2027-11-30
n2    active  compute  2026.1.1       2026.2.0  2026.2.0  2026.1.1  confirmed 2026.2.0        yes          2027-11-30
n3    active  compute  2026.1.1       2026.1.0  -         2026.1.1  unknown: boot_unreadable  yes          2027-11-30
n4    active  compute  2026.1.1       2026.1.0  -         2026.1.1  none                      yes          2027-11-30
```

- `OS`: the version of the operating system image the node reports running.
- `TARGET`: the version an administrator set for the node with `torngat node set-host-version` (`-`: none). It is what
  will be installed, not what the node runs: **in this version it has no effect beyond being shown**, and the command
  that writes a new image to a node, which will take only this version, comes next. See
  [Target host version](nodes.md#target-host-version).
- `PLATFORM`: the version of the platform extension merged on it (`-` while none is merged).
- `HOST UPDATE`:
  - `-`: the node reports no host status: it is not on the host image (a development machine), or has not said yet.
  - `none`: nothing to say: no other version on the disk, or nothing that tells how the last one went.
  - `trial <version>`: a new version runs for the first time and is not kept yet.
  - `confirmed <version>`: the node reports that this version passed its boot check and was kept.
  - `FAILED <version>`: the node runs an older version while this newer one is on its other copy: it was tried and
    not kept (or the older one was started by hand, see below).
  - `unknown: <reason>`: the node could not tell. `boot_unreadable`: it could not read how this start went (the boot
    loader's variables) for five minutes, or since it started; `slots_inconsistent`: what the two copies on its disk say does
    not match the version it runs, so they are left out; `update_inconsistent`: its last update did not match the
    versions, so it is left out; `not_accepted`: the controller could not accept the host status the node sent (too large, or a
    newer node's, for instance), so it keeps none of it (the controller's log says why, once per node). The
    versions the node could read are still shown, except with `not_accepted`. Look at the node itself
    (`journalctl -u torngatd` says which, once). A reason this version of `torngat` does not know is shown as
    `unknown: other`; `torngat node get NAME` shows it as the node sent it.

`FAILED` is not a record kept by the node: it is inferred from what the two copies hold, a newer version on the other
copy while the node runs the older one, outside a first start. It is also shown when someone starts the older version
by hand from the boot menu after the newer one was kept.

`torngat node get NAME` shows the details in `status.host`:

```json
"host": {
  "os_version": "2026.1.0",
  "platform_version": "2026.1.1",
  "slots": {
    "booted": "a",
    "a": {"contents": "image", "version": "2026.1.0"},
    "b": {"contents": "image", "version": "2026.2.0"}
  },
  "last_update": {"state": "failed", "version": "2026.2.0", "reason": "not_marked_good"}
}
```

- `slots`: the two copies of the operating system on the system disk (`a` and `b`), which one the node started from
  (`booted`), and what each holds: `empty`, an `image` of a version, or `unknown` (labels that are not one image's,
  such as a copy being written).
- `last_update.state`: `none`, `trial`, `confirmed`, `failed` or `unknown`. `failed` and `unknown` have a `reason`.
  A failed one's is today always `not_marked_good`: the new version did not pass its first start (the disk not
  unlocked by the TPM, the platform or `torngatd` not running, too slow), whatever the cause. The node's journal of
  that start says which (`journalctl -b -1 -u torngat-boot-check` on the node, when the journal of the previous start
  was kept).
- A node shows `confirmed` again after later restarts as long as the other copy holds an older version. It shows
  `none` when the other copy is empty, and also when the new version was started again by hand from the boot menu
  after its try was used (it was never kept).
- When the node cannot read how this start went for a moment, it keeps showing what it last read; after five looks
  in a row (about five minutes), it shows `unknown: boot_unreadable` until it can read it again.
- A part the node cannot read is left out rather than guessed: an image whose version is not
  `year.release.revision`, for example, shows no `OS`.
- The node looks at this every minute and sends it when it changed, so a version that was just kept shows
  `confirmed` within a minute or two.

## Release signing keys

A node trusts the certificate that is in its image, and boots only an image signed by the matching key.
The keys are never in the repository or on a developer's machine; they exist in clear only in the
owner's memory-backed directory while the owner makes them, in the release environment's secrets and in
the encrypted offline backup.

Development builds (`--dev`, for labs) use development keys of their own, which a release build refuses: lab nodes do
not boot a release image, and release nodes do not boot a development one. A release build takes only the
certificates pinned in the repository and never makes a key.

How the project makes, keeps and changes these keys is described in the source repository, in `docs/RELEASING.md`.

## Verify a download

Each release on the project's GitHub releases page has these files:

| File | What it is |
|---|---|
| `torngat_<version>_x86_64-linux-musl` | the `torngat` command-line tool, for any x86_64 Linux (rename it `torngat`, make it executable) |
| `torngat-platform_<version>.raw` | the platform extension, for nodes that run a release image; install it with `torngat-install-extension FILE` |
| `SHA256SUMS` | the SHA-256 checksum of each file above |

The host image is not among them yet: it has no way to log in until first-boot setup exists.

Download the files you need and `SHA256SUMS` into one directory, then:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Every file you downloaded must say `OK`.

What this proves: the file is the one listed on the release page, not damaged on the way. What it
does not prove: who made it. `SHA256SUMS` comes from the same page as the files, so whoever could
change a file there could change its checksum too.

The three files also have a build attestation: one statement, signed while the project's release
workflow built the release, that ties each file's SHA-256 to that workflow, the project's
repository on GitHub and the version's tag. It is signed with a short-lived certificate issued to
that one run of the workflow, not with a key someone keeps. Check it with the GitHub command-line
tool, `gh`, version 2.102.0 or later (`gh --version`; earlier versions check `--signer-workflow`
less strictly), signed in to GitHub (`gh auth login`), since it fetches the attestations from
GitHub. For each file, with the release's version in place of `2026.1.0`:

```sh
gh attestation verify torngat-platform_2026.1.0.raw --repo nelsoon/torngat \
  --signer-workflow nelsoon/torngat/.github/workflows/release.yml \
  --source-ref refs/tags/v2026.1.0 --deny-self-hosted-runners
```

It must succeed (exit status 0). If it fails, do not use the file: either it is not what the
workflow built for that tag, or the check could not be made (no network, not signed in).
`--repo` alone would accept an attestation from any workflow of the repository;
`--signer-workflow` and `--source-ref` hold it to the release workflow and the version's tag.

What this proves: the file is byte for byte one that a run of the project's release workflow, on
GitHub's own runners, built and attested for that tag. It is not necessarily the one released: a
build of the same tag that was attested but never published passes too. The next check covers
that. What it does not prove: that the code is good or free of mistakes, or that the workflow and
the code it built were not changed by someone able to change the repository; it vouches for where
the file came from, not for what it does.

Then check each file against the published release, with the same version:

```sh
gh release verify-asset v2026.1.0 torngat-platform_2026.1.0.raw --repo nelsoon/torngat
```

It must succeed too. GitHub signs a statement of the release's files when the release is
published, and the project publishes its releases as immutable: their files cannot be replaced
afterwards. If this check fails on a file whose attestation passed, do not install the file:
it is not the one the project released. What this proves: the
file is the one attached to the published release of that version.

The platform extension also carries its own signature: a node merges it only if it was signed with
its image's own key, whatever other keys the machine's firmware trusts; otherwise
`torngat-install-extension` refuses it and keeps the previous one, and a file put in place by hand
is not merged at boot. The command-line tool has no such signature: its build attestation is what
ties it to the project.

## Retire a node

First [remove the node](nodes.md#remove-a-node) through the API, once nothing is left on it: that frees its name, and the
node can no longer connect or get any volume key. Nothing changes on the machine itself, so the keys already on it stay
there: erase its disks. For the root file system it is enough to erase the key slots, which **cannot be undone** and
destroys the running system (it asks for `YES`):

```sh
cryptsetup erase <root partition>
```
