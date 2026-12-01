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

To see whether a new version was kept, check the version that runs ([below](#which-version-runs)): after
a fallback, the node reports the previous version. Today, a new version can only be installed by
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
| A node's image | `hostnamectl`, or `/etc/os-release` on the node | `PRETTY_NAME="Torngat 2026.1.0 unnamed (Debian ...)"`, and `TORNGAT_RELEASE_NAME=` |

The release name is 1 to 32 ASCII characters: letters, digits, `.`, `_` or `-`, the first a letter or a digit
(no spaces, no accented letters). The build refuses any other, in the API crate and in the image build alike.

The image's version is also in the name of its file, `torngat_<version>.raw`. A node whose agent version differs
from the controller's has not been updated with it.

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

The platform extension also carries its own signature: a node merges it only if it was signed with
the key its image trusts; otherwise `torngat-install-extension` refuses it and keeps the previous
one. The command-line tool has no such signature.

**Not available yet:** checking that a file was built by the project's own release workflow
(signed build attestations). No release has them yet; this page will say how to check them once
releases carry them.

## Retire a node

First [remove the node](nodes.md#remove-a-node) through the API, once nothing is left on it: that frees its name, and the
node can no longer connect or get any volume key. Nothing changes on the machine itself, so the keys already on it stay
there: erase its disks. For the root file system it is enough to erase the key slots, which **cannot be undone** and
destroys the running system (it asks for `YES`):

```sh
cryptsetup erase <root partition>
```
