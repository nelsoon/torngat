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

A node trusts the certificate that is in its image, and boots only an image signed by the matching key. Release images are signed with keys that exist only in the project's release
environment and in an encrypted offline backup. The keys are never in the repository or on a developer's machine;
they exist in clear only in the owner's memory-backed directory while the owner makes them (below), in the environment's secrets
and in the encrypted offline backup.

Development builds (`--dev`, for labs) use development keys of their own, which a release build refuses: lab nodes do
not boot a release image, and release nodes do not boot a development one. A release build takes only the
certificates pinned in the repository and never makes a key.

How the project makes, keeps and changes these keys is described in the source repository, in `docs/RELEASING.md`.

## Retire a node

First [remove the node](nodes.md#remove-a-node) through the API, once nothing is left on it: that frees its name, and the
node can no longer connect or get any volume key. Nothing changes on the machine itself, so the keys already on it stay
there: erase its disks. For the root file system it is enough to erase the key slots, which **cannot be undone** and
destroys the running system (it asks for `YES`):

```sh
cryptsetup erase <root partition>
```
