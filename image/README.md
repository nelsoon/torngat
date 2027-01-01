# Host image

Every Torngat node runs the same immutable host image, built with [mkosi](https://github.com/systemd/mkosi)
from Debian 13 packages. Its disk has **layout 1**:

| Partition | Size | Contents |
|---|---|---|
| ESP | 512 MiB | systemd-boot and signed unified kernel images (UKI): kernel, initrd and command line |
| `usr` slot A (erofs, read-only) | 3 GiB | the operating system, verified block by block by dm-verity; labelled `torngat_<version>` |
| `usr-verity`, `usr-verity-sig` of slot A | 256 MiB, 16 KiB | the verity hash tree and its signed root hash |
| `usr`, `usr-verity`, `usr-verity-sig` of slot B | the same | empty (labelled `_empty`): where an update writes the next version |
| `root` (LUKS2 + ext4, writable) | the rest | `/etc` and `/var`: node identity, state, installed extensions. Not in the image: the initrd creates it at first boot, on the rest of the disk, from a template in `/usr`. |

Each UKI finds its own `/usr` slot: the `usrhash=` on its signed command line is the slot's verity
root hash, whose two halves are the UUIDs of the slot's data and hash partitions. The slots have fixed
sizes, which an installed node cannot change: `build.sh` stops when `/usr` fills more than 75% of
one. Nodes installed from an image with one `/usr` slot (before this layout) must be reinstalled.

Layout 1, exactly (`build.sh` checks it on every build): a GPT with, in this order, the ESP (512 MiB),
then slot A (`usr` 3 GiB, `usr-verity` 256 MiB, `usr-verity-sig` 16 KiB, labelled `torngat_<version>`,
`torngat_<version>_verity`, `torngat_<version>_verity_sig`), then slot B (the same three types and
sizes; `_empty` while empty, then the labels of the version written there), then the root, made at
first boot. Seven partitions in the image, eight on a node. A UKI of layout 1 on a disk of the older
layout (one slot) finds no partitions with the UUIDs its `usrhash=` names: it waits for them (90
seconds), then stops in emergency mode, or reboots into the previous image in a trial boot, without
having mounted the root (expected from the boot order; not tested). Rules for the host updater (from
the next part of the host update on): it refuses a disk that is not layout 1, and refuses to install a
version whose root hash is already in the other slot (the partition UUIDs would be the same twice).

The ESP is mounted on `/efi` when something uses it (`torngat-esp-generator`; systemd's own is off
with `systemd.gpt_auto=no`), `nosuid,nodev,noexec`, readable by root only. systemd-boot itself is
never updated from `/usr` (`systemd-boot-update.service` is removed from `/usr` and masked): the boot
loader has one copy, not two like `/usr`, so a new one that fails could not fall back. What writes to
the ESP at boot: systemd-boot renames a UKI with a boot counter, `systemd-boot-random-seed.service`
refreshes `loader/random-seed`, and `systemd-bless-boot` renames a UKI it marks good. Instances and
`torngatd` cannot reach it by its path (`/efi` is inaccessible in their units); `torngatd` runs as
root, though, and could still open the partition's device. It is unmounted again after 2 minutes
unused. The generator takes the UUID only from a volatile variable (`loader-var`), and before each
mount `torngat-esp-check` refuses it when more than one partition has that UUID (a copy of the image
attached since the boot, such as an installation stick).

The systemd-sysupdate timers are removed from `/usr` and masked (`check-usr.sh` refuses a `/usr` with
them or with `systemd-boot-update.service`): `_empty` is systemd-sysupdate's own convention, so a
definition in `/etc/sysupdate.d` would otherwise install into slot B and reboot by itself. The
`systemd-sysupdate` program stays, for host updates.

The platform itself (`torngatd` and its systemd units) is not part of `/usr`. It ships as the
**`torngat-platform` system extension**: a separate signed erofs image in
`/var/lib/extensions/`, merged over `/usr` at boot by `systemd-sysext`. Updating the platform
means replacing that one file: no new OS image, no reboot.

QEMU comes from trixie-backports (pinned in `mkosi.sandbox/etc/apt/preferences.d/qemu`).

## Build

Needs Debian 13 (or newer) with mkosi 25+, systemd-repart 257+, systemd-ukify, erofs-utils
(systemd-repart makes the erofs `/usr` and extension with it), sbsigntool, efitools, binutils,
mtools, fdisk, jq, cpio, zstd, apparmor (`apparmor_parser`, for the extension's profiles) and root. Build `torngatd` first on
Debian 13, so it links against the image's libraries:

```sh
cargo build --release -p torngatd --locked
(cd formulas && CGO_ENABLED=0 go build -mod=vendor -trimpath -buildvcs=false -ldflags=-s -o ../target/release/torngat-formulas ./cmd/torngat-formulas)
scripts/release/build-pages.sh target/pages
sudo image/build.sh --dev --torngatd target/release/torngatd --formulas target/release/torngat-formulas \
  --pages target/pages/torngat-pages.tar --authorized-keys ~/.ssh/id_ed25519.pub
```

The formula program ([formulas/README.md](../formulas/README.md)) is a second program of the extension: build it with
the Go of `formulas/go.mod`. The build stops without it, as a controller without it refuses what customers' limits with a
formula are on.

The pages of the web interface ([web/README.md](../web/README.md)) are the third part: `build-pages.sh` needs the Node of `web/.nvmrc` and
fetches the packages of the lock file, none of which is needed on the machine that builds the image. A `--dev` build without
`--pages` goes on, and says that it has none.

`image/test/web-unit-vm.sh RAW TORNGATD` runs the check of the pages' program under its unit (`image/test/web-unit.sh`) as root on the
systemd and the kernel of an image that was built, in a machine of its own, and shows that the check fails when the unit lacks a line.
Another program has port 443 of that machine, as can be on CI's: the check runs the unit in a network of its own.
**Run it when the image gets another systemd or kernel**: a systemd that cannot hold a program to one port (`SocketBindDeny=`) goes
on without it, and CI runs the check on another systemd than the image's.

This is a lab image (`--dev`, with development keys it creates); a release build, without `--dev`,
needs the release keys (see [Signing keys](#signing-keys)). It writes
`image/out/torngat_<version>.raw` (the disk image) and `image/out/torngat-platform_<version>.raw` (the extension, also preinstalled in the image),
and what an update of the host installs: the UKI, `torngat_<version>.efi` (the same file as the one on the
image's boot partition, which `build.sh` renames from the image tool's `torngat-<kernel version>-<usr hash>.efi` to this name, and
checks), and the three partitions of
`/usr` slot A, `torngat_<version>.<type>.<partition UUID, 32 hex digits>.raw` (types `usr-x86-64`,
`usr-x86-64-verity`, `usr-x86-64-verity-sig`). `build.sh` checks that these are the image's own,
the layout above, the 75% limit, the UKI's command line (`check-cmdline.sh`: `root=`, `panic=30`,
nothing found by type, no later value overriding these, no `sysctl.` option, no `torngat.test.`
switch in a release build; only words of printable ASCII one space apart, as mkosi and ukify write
them, then at most a newline and the one NUL at the end: no tab, other whitespace, control byte or
byte from 0x7F up, which the kernel, systemd and the check would split differently; no quote,
backslash or `--`, which would make the kernel or systemd read it otherwise; a fixed list of options,
not an allowlist: the others, such as `usrhash=`, `mount.usr=`, `init=`, rely on the command line
being built from `mkosi.conf`, signed in the UKI and measured), and `check-usr.sh`: the runtime
watchdog in `/usr` and in the initrd with its drivers (not empty files), and no unit in `/usr` that
would update the boot loader or install into the empty slot by itself. The initrd is read by
`extract-initrd.py`, which accepts only what mkosi and ukify make now: zstd-compressed cpio archives
in the `newc` format, one after the other, with only zeros between them. An initrd with an
uncompressed archive (or one compressed otherwise) is refused at build time. Images built without
ZFS have two zstd-compressed archives and pass; a `--zfs` build has not been through this check yet,
and would be refused at build time if its initrd ends with an uncompressed archive.
The disk image is about 7 GiB with its empty slot (a sparse file: it takes less space on disk).
`--zfs` adds ZFS (see [storage](../docs/admin/storage.md)); it also needs xz-utils and more time.
`--dev` adds root autologin on the console: never use it outside a lab.

### Signing keys

`image/keys/signing.{key,crt}` sign the boot loader and the UKI (Secure Boot), the `/usr` verity root
hash and the platform extension. The kernel inside the UKI is deliberately not signed with it: that
kernel could be booted with any initrd and command line (`tools/ukify`). `build.sh` checks both.
`keys/pcr.{key,crt}` (RSA 2048) sign the TPM policy that unlocks the root. The certificate is installed as `/usr/lib/verity.d/torngat.crt`; the host only merges extensions
signed with that certificate itself (see [Extension trust](#extension-trust)). Keep `image/keys/` out of version
control. `--keys DIR` takes the keys from another directory, with the same file names.

Release and development keys are kept apart:

- `--dev` images let anyone log in as root, so they use their own pairs, `dev-signing.*` and
  `dev-pcr.*`. If both files of a pair are missing, `build.sh` creates it, with `OU=development` in
  the certificate's subject; it refuses a certificate without that mark.
- A release build (no `--dev`) never creates a key: without `signing.{key,crt}` and `pcr.{key,crt}`
  it stops before building anything. It refuses a certificate whose subject mentions
  `development`, so a development pair copied or renamed to the release names is refused.
- A release build takes only the release certificates pinned in `image/release/fingerprints`
  (SHA-256 of the DER form, one `sha256sum` line each for `signing.crt` and `pcr.crt`; `#` comments
  and blank lines are skipped, any other line stops it). It stops while nothing is pinned, which is
  the case until the release keys are made ([Releasing Torngat](../docs/RELEASING.md)).
  There is no option to skip this; `--dev` builds do not read the file.
- Both refuse a key that is not the certificate's, and a certificate with the same public key as
  another of the four in the same directory (a development key with a new, release-looking
  certificate, or one key for signing and PCR policy); certificates elsewhere are not seen. Keys
  with a passphrase are not supported.
- Both refuse a certificate file that is not exactly one PEM certificate as `openssl` writes it
  (whitespace around it is fine): the file is installed whole, so a second certificate or other
  text in it would reach the image without being checked or pinned.
- Both refuse a key directory not owned by root or by the user who runs the build (`SUDO_UID` under
  sudo), or writable by anyone but its owner: the files are checked first and used by path later.
  This is checked before a `--dev` build makes its pairs; when the directory is missing, it is the
  directory it would be made in that is checked.

`image/build.sh --check-keys [--dev] [--keys DIR]` does only this (creating development pairs as a
`--dev` build would), pins included, without root or mkosi. A full build runs the same checks
before it builds or signs anything, and compares the keys and certificates again once the image is
built (a file changed during the build stops it).

With `--zfs`, ZFS is compiled by the user who ran `sudo`, and that code runs while the keys are in
use. So the build also requires both key files to be root's with mode 600, and the certificates,
the key directory and every directory above it up to `/` to be root's and writable by root only.
`image/keys` in a checkout owned by a normal user is refused: keep the keys in a directory such as
`/root/torngat-keys` and give it with `--keys` (a `--dev` build creates the pairs there the first
time). To keep existing development keys (and not enroll new ones on lab machines), move them:

```sh
sudo install -d -m 700 /root/torngat-keys
sudo mv image/keys/dev-signing.* image/keys/dev-pcr.* /root/torngat-keys/
sudo chown root:root /root/torngat-keys/*
sudo chmod 600 /root/torngat-keys/*.key
sudo chmod 644 /root/torngat-keys/*.crt
```

`scripts/test-image-keys.sh` tests all this: `--check-keys`, and the full build with stub tools, where
nothing may run before the checks passed. Pairs made
before the mark existed are refused: the development ones (delete `dev-signing.*` and `dev-pcr.*`
and build again), and the `signing.*` and `pcr.*` that a release build used to create by itself
(they are development keys; build lab images with `--dev`). Then enroll the new key on lab
machines and reseal their root ([Updates and changes](../docs/admin/changes.md)).

`sysext/build.sh`, called directly, does none of these checks: never use it to sign a release
extension; `build.sh` builds that one.

Release keys are never in `image/keys` on a developer's machine: see
[Releasing Torngat](../docs/RELEASING.md). Release images are built
only by the release workflow, through `scripts/release/build-image.sh`
([Cut a release](../docs/RELEASING.md#cut-a-release)).

### Branding

The host says Torngat on the boot menu, the console and `hostnamectl`: `mkosi.postinst.chroot` writes
`/usr/lib/os-release` (`ID` and `VERSION_ID` stay Debian's, which the platform extension matches on).
The boot splash, a mountain ridge under the northern lights that fades to black all around (it is shown centred on a
black screen, at most 800 wide), is `tools/splash.bmp`; `tools/ukify`
puts it in the UKI, so it is signed and measured with the kernel. Make it again with
`image/branding/splash.py image/tools/splash.bmp` (needs Pillow and fonts-dejavu-core). The console
banner and login message are `mkosi.extra/etc/{issue,issue.net,motd}`.

## Try it in a VM

```sh
image/boot.sh image/out/torngat_<version>.raw
```

UEFI, a software TPM with an endorsement certificate, nested KVM and SSH on `localhost:2222`. The
copy of the image is grown to `DISK_SIZE` (default 16G).

With `SECURE_BOOT_VARS=FILE` the firmware enforces Secure Boot with the keys in that variable store
(`virt-fw-vars`, Debian package `python3-virt-firmware`, makes one; see `test/secure-boot.sh`).

## Enroll the Secure Boot key

Clear the platform key in the firmware setup, which puts it in Setup Mode (keep the other keys), boot
the image and run:

```sh
torngat-enroll-secure-boot
reboot
```

It adds the image's certificate to the machine's keys and installs it as the platform key. The
root file system is made anew at the next boot (see below), so do this before setting up the node. The
existing keys are kept, as option ROMs of network cards and GPUs are usually signed with them; it
refuses to run if there are none, unless given `--allow-no-vendor-keys`. With vendor keys kept, the machine
still boots other systems signed by them: Secure Boot alone does not tie it to this image. Not every
firmware supports this.

Use a signing key made for this purpose and never one that signed images before the kernel was
wrapped in a UKI: those contain a signed kernel that boots with any initrd, and only a revocation
(`dbx`) would stop it. The same goes for old, vulnerable releases, as there is no rollback protection
yet. After the reboot, check that `bootctl status` says Secure Boot is enabled.

## Seal the encrypted root

Without a TPM the key of the root is a file on the boot partition (`torngat/root.key`), which protects
nothing, and it cannot be sealed. `image/test/no-tpm.sh` tests that. With a TPM 2.0, the root is encrypted from the first boot, but provisional until Secure Boot is on:
enrolling the key makes it anew, empty, at the next boot. Then:

```sh
torngat-seal-root            # shows the recovery key, once: store it away from this machine
```

The TPM unlocks the disk only with Secure Boot in this state (PCR 7), in the initrd of a UKI whose
policy we signed (PCR 11), with nothing added to its command line or extensions (PCR 12 and 13) and before any root was
opened (PCR 15). `torngatd init` and `join` refuse a root that is not sealed. When the TPM refuses
(changed Secure Boot keys, a `dbx` update, a new TPM), the recovery key is asked for on the console
(except in a trial boot, which reboots into the previous image instead: see [below](#trial-boots-and-fallback));
then run `torngat-seal-root --reseal`. It accepts the firmware as it is, so find out first why the TPM
refused, and be careful with a recovery key prompt that you did not expect.

`torngat-seal-root` refuses a machine whose firmware ran code signed by others, which is usual with
network cards and GPUs: another boot loader signed with the same key could then unlock the disk.
`--allow-other-signers` accepts that.

Until it is sealed, a machine must be in trusted hands. From then on this protects the disk without its machine, or with another system booted on it. It does not protect
a whole stolen machine, which boots by itself into our signed system; a TPM whose bus is tampered
with; or the integrity of the data. Old signed images can still unlock the disk. Someone with the
disk can put an encrypted root of their own in its place: the image boots it, but it cannot get at
the original.

`image/test/sealed-root.sh` tests all this; same environment as the test below.

## Secure Boot test

`CERT=FILE SSH_KEY=KEY image/test/secure-boot.sh IMAGE` boots the image in VMs with Secure Boot: it
boots with our certificate, is refused with an unrelated one or with a changed kernel command line,
and can be enrolled from Setup Mode without losing vendor keys. Run it as a normal user, with a
readable copy of the signing certificate (`dev-signing.crt` for a `--dev` image) as `CERT` and an image built with `KEY` authorized.

## Storage test

`image/test/storage.sh IMAGE`, same environment: LVM and LUKS2 over a power cut, volume groups of other
machines or inside volumes are not visible, nothing is activated by itself; with `--zfs` also module
signatures, pools of other machines, and LUKS2 on a zvol.

## Image import test

`CERT=FILE SSH_KEY=KEY image/test/images.sh IMAGE`, same environment, with internet access: imports the Debian 13 cloud image (checksum from
Debian's `SHA512SUMS`) through the API, and checks that a wrong checksum fails, a private address is never fetched, and
deleting the image deletes its volume; an instance boots from a boot disk made from it. With `DRIVER=zfs` (an image built
with `--zfs`) the pool is a ZFS pool, exported first so that `torngatd` imports it. `crates/agent/tests/image_tool.rs`
(as root, on a VM) checks `qemu-img` in its sandbox on loop devices; `crates/agent/tests/lvm.rs` and
`crates/agent/tests/zfs.rs` check the storage drivers.

## Recovery test

`CERT=FILE SSH_KEY=KEY image/test/recovery.sh IMAGE`, same environment, plus `qemu-img`, `mtools` and `sfdisk`: a Debian guest (the cloud
image with a NoCloud seed for cloud-init on its EFI partition, uploaded through the API) writes numbered records to its
data disk, each flushed before it says so on its console. Then `torngatd` is restarted (QEMU goes on), the node is
rebooted (the guest is shut down first, then started again) and its power is cut (QEMU of the node killed): each time the
instance comes back and the guest finds every record it acknowledged. `DRIVER=zfs` as above. About 10 minutes.

## Hardware test

`image/test/hardware.sh IMAGE`, same environment: boots on emulated server disk controllers and network
cards, unlocks the root with a USB keyboard, checks drivers, firmware files and microcode.

## Hardening test

Every image, dev or release, is built so that no process on the node reads another's memory with
`ptrace`, `/proc/<pid>/mem` or `process_vm_readv`, root's included (#144 step 1; a root login, PID 1 and the
agent keep another way, through the system manager, see `docs/SECURITY-NOTES.md` N10): Yama's ptrace scope 3 and the other settings of
`usr/lib/sysctl.d/99-torngat-hardening.conf`, the same file in `/usr` and in the initrd (`check-usr.sh`
checks both), so that it is set before the root is mounted and cannot be lowered after;
`lockdown=confidentiality` on the signed command line, and no `apparmor=` or `apparmor.` option,
`security=` or `lsm=` word, no `bootconfig` word and no `initcall_blacklist=` entry starting with
`apparmor` or `aa_`, or exactly `securityfs_init`, there, which could turn AppArmor off or change the LSM
set or order (`check-lockdown.sh`); debugfs and tracefs not mounted (`sys-kernel-debug.mount` and
`sys-kernel-tracing.mount` masked). For the agent's AppArmor profiles (#144 step 1, S1-9b) the image
has the `apparmor` package (parser and library), Debian's `apparmor.service` masked (it would load
`/etc/apparmor.d`), and two units of its own: `torngat-apparmor-root.service` (`apparmor-root`)
writes `/run/torngat-apparmor/root-device`, the rule that denies the root's device-mapper node, and
fails when `/` is not on the node named `root`; `torngat-apparmor.service` (`apparmor-load`), after
it and after the extensions are merged, compiles the agent's profiles from the merged platform
extension, then loads them, with an empty parser configuration of its own and no cache.
The loader is wanted by `multi-user.target`, and the agent's unit (in the extension) requires it and
names its profile (`AppArmorProfile=torngat-agent`): the agent does not start without it. The
profiles are in the extension, `sysext/tree/usr/lib/torngat/apparmor.d/`: `torngat-agent` (six
profiles: the agent's, and one each for `lvm`, `cryptsetup`, `zfs`, `ip` and `nft`, stacked on it by
the agent's exec rules), the rule files under `rules/` and the kernel's feature list under `abi/`.
`sysext/build.sh` compiles them as the loader does (`sysext/check-profiles.sh`) before it builds the
extension, so it needs `apparmor_parser` (the `apparmor` package). `torngat-install-extension`
loads them again after each merge it makes, before the agent restarts, puts the previous extension
back when they do not load or when the new extension has none, and puts back a previous one without
profiles with a warning. `check-usr.sh` refuses an image without the masks, the library, the
parser, the units or their scripts, with a condition or a drop-in in either unit (but the dev
switch's), without the loader's `multi-user.target` link, or with the agent's profile in the base.
A `--dev` image adds the AppArmor test switch: a drop-in of the loader runs
`/usr/lib/torngat/apparmor-dev` after each start and reload, which loads the probe profile
`torngat-agent-probe` (the agent's rules, any program of `/usr` run under them, loop devices for
`--fake-storage`) and, with `torngat.test.apparmor=complain` on the signed command line, the six
again in complain mode; `check-usr.sh` refuses all of it in a release image. In a trial boot the
boot check also waits for AppArmor on, the six in enforce mode and no other profile (but the probe
in a dev image), the root device's rule naming the device of `/`, the root's key a keyring
reference, and on a joined node the agent under its profile. The boot check waits for the
ptrace scope and lockdown and for no swap (`boot-check`). `check-usr.sh` also refuses a second line setting the ptrace
scope (in `/usr` or the initrd), an initrd without `systemd-sysctl`, and debug or tracing mounts that are
not masks. The node daemon runs as root bounded to four capabilities, in group `tss` only (the TPM's: its
helper opens `/dev/tpmrm0`, `tss:tss` 0660, through it; `check-usr.sh` refuses an image without that udev rule or
without group `tss` in the root's template, and one whose `systemd-sysusers` does not run at every boot: it adds the users of
a new image to the `/etc` that a node keeps), with
`SystemCallFilter=~@debug bpf process_vm_readv process_vm_writev fanotify_init open_tree move_mount fsopen
fsconfig fsmount fspick mount_setattr` (a refused call fails with `EPERM`; native calls only) and
`RestrictNamespaces=~user`, its local socket made by `torngatd.socket` and the ZFS, md and loop modules loaded before it starts
(`torngat-zfs-load.service`).

`NODE=ADDRESS SSH_KEY=KEY image/test/hardening.sh [SCENARIO...]` is its lab test, run like
`test/host-update.sh` against a node that is already up, a member of the store: the agent's unit and
process, that `bpf()`, `perf_event_open()`, `pidfd_getfd()`, `process_vm_readv()`, `fanotify_init()` and
`open_tree()` fail with `EPERM` under its bound and `unshare -U` is refused (x86-64 nodes only; skipped and said
so otherwise), the kernel's settings (scenario
`reboot` also writes a lower ptrace scope for the next boot, under the hardening file's own name in `/etc`,
then reboots), that root cannot ptrace the controller program (`strace -p` refused) or open its memory and the agent's bound opens none of
its files, which long-running processes hold `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`,
`CAP_SYS_MODULE` or `CAP_SYS_PTRACE` (against a list, in `docs/SECURITY-NOTES.md` N8), and that the path
the system manager still gives the agent is open (N10). On a dev image (its probe profile runs a shell
command under the agent's rules), scenarios `profile`, `stacks` and `rootdev` check the AppArmor profiles
(N9, N10 P4): the six in enforce mode and the agent under its own, what the agent's rules refuse (the
controller's directory, writes where root programs read, mounts), each tool's stack (the agent's state and
the TPM refused, the system manager still reached: N9's "Not covered"), and the root's device refused by
each of its names, a second mapping of it busy and the TPM's refusal of its key after boot; on a release
image they say so and stop. It never prints a key: a file of the
controller's is only opened and the exit status read. `hardening.sh list` names the scenarios. Several
of these settings are lab-only defaults until a lab run confirms them (the capability set, the device
list, the modules unit, the system call filter, lockdown, the N8 list, the owner of `/dev/tpmrm0` (`tss:tss` 0660,
opened through the agent's group `tss`), the
sysctl file in the initrd).

## Set up a node

The image boots with the platform installed but idle. On the first node:

```sh
torngat-enroll-secure-boot    # see above; then reboot
torngat-seal-root             # shows the recovery key
torngatd init --name n1 --peer-address <its address> --admin-key torngatk1-sha256:...   # creates the cluster; node key in the TPM
systemctl start torngatd
```

On the others, the same two, then `torngatd join --name <name> --controller <host> --token-file <file>` then
`systemctl start torngatd`. The fingerprint given to `--admin-key` is that of a key made on your own machine with
`torngat admin-key new` ([install](../docs/admin/install.md)). A joined node has no role: give it `compute` with `torngat node set-roles <name> compute`
to run instances. From then on `torngatd.service` starts at every boot.

## Update the platform

```sh
torngat-install-extension torngat-platform_<new>.raw
```

It replaces `/var/lib/extensions/torngat-platform.raw`, re-merges the extensions and restarts
`torngatd`. Running instances are separate processes and keep running while `torngatd` restarts,
each with the QEMU process it was started with until it is next restarted
(`test/host-update.sh` scenario 13 checks it).
An image not signed with this image's certificate is refused before anything changes, and so is
one older than the merged extension: `check-extensions --update` reads `SYSEXT_VERSION_ID` from the
image once it passed the checks (through dm-verity, under the root hash it just verified; never
from the file name), and from the merged `/usr`, and compares them as `Version` in
`crates/hostupdate` does. The same version again is accepted; a version that is not one line
`year.release.revision`, in either, is refused. With no platform extension merged, the installed
file is compared with (checked and read the same way); a check of it that fails, for any reason,
refuses every install until it is removed. With no installed file there is nothing to compare with. A check that could not be done (loop device,
dm-verity device, mount) refuses the install as not decided. One install runs at a time (`flock` on
`/var/lib/extensions/.torngat-install-extension.lock`). A run cut short after the new file was put in
place leaves `torngat-platform.prev`: the next run removes it when it is the same file or bytes as
the one in place, puts it back when nothing is in place, and otherwise stops, changing nothing. No
check of either file decides. The check's temporary files are in `/var/lib/torngat-check` (root
only, on the root file system), not in `/tmp` or `/run`, which others can fill. The extension preinstalled in an image is the image's own version, and is used
only at the first boot: an OS update keeps the installed one. If the new
image does not merge for another reason (another OS version, damaged), the previous extension is
put back. Do not copy files into `/var/lib/extensions` by hand: `systemd-sysext`
refuses the whole merge when any one image there is bad, which would leave the node without the
platform until the file is removed.

## Trial boots and fallback

Every boot image on the ESP is named `torngat_<version>.efi`, with a boot counter while it is on trial
(the image's own, which `build.sh` renames, and the ones an update installs): `torngatd host-update stage` and
`cancel` decide from these names, and refuse to run, changing nothing, while a file ending in `.efi` in
`EFI/Linux` has another name (rename it to its version's name if it is a boot image of this system, remove it if
not), or while a temporary file of an update (`.stage-torngat_<version>….efi.tmp`) sits beside a boot image file
of the same version (any boot counter, or none) and size (a power cut can leave the two sharing their data:
repair the partition with `fsck.vfat` from a rescue system first, and if the refusal remains after the repair,
remove the temporary file). An image built before this naming rule has its first boot image as
`torngat-<kernel version>-<usr hash>.efi`: a node installed from one is installed again from a current image;
never rename onto a file that exists.

An update installs its UKI with a boot counter of one try, `torngat_<version>+1.efi`. systemd-boot
boots the newest entry and counts the try (`+0-1`); the next boot starts the previous entry unless
this one was marked good by then. systemd-boot sets `LoaderBootCountPath` (volatile) to the new name
at each boot of a counted entry, also of one with no tries left (`+0-1` becomes `+0-2`, when it is
the only entry or chosen in the menu). `/usr/lib/torngat/trial-boot` decides: a trial boot is a
volatile variable naming a counted UKI under `\EFI\Linux\` that had a try left (`+L-D` with L > 0, or
`+0-1`). Anything else is a normal boot. Whoever can write the ESP (with the disk, or as root) can
rename the counters and so choose which of the signed images on it boots. In a trial boot:

- The initrd never asks for the recovery key (`unlock-root` passes `headless=1`): a root the TPM
  does not unlock, like any failure that would stop in emergency mode (`make-root`, the barrier,
  `/usr`), reboots instead (`emergency.service.d/10-torngat.conf`, `trial-boot-failed`).
  Outside a trial boot this is unchanged: the recovery key is asked for, and emergency mode stays.
- `torngat-boot-check.service` (in `/usr`, required by `boot-complete.target`, which only a trial boot
  starts) waits until the root was unlocked by the TPM (or, on a machine without one, by its key
  file), the platform extension is merged, systemd-networkd and Open vSwitch are active, and on a
  node that is set up `torngatd` too, and `/run/torngat/ready` (which `torngatd` writes once, at its first completed comparison with its controller (registering is not enough), and removes as the first thing `torngatd run` does and again when the agent starts; empty, under `/run`), all for 30
  seconds in a row without `torngatd` restarting. A node that is not set up needs neither. Then
  `systemd-bless-boot` marks the entry good (it loses its counter). A failure of the check, or 15
  minutes of it without success, reboots; a shutdown or reboot asked for meanwhile stays what it was.
  If marking it good fails (the ESP cannot be written), the console and the journal say so
  (`torngat-bless-failed.service`, only when `systemd-bless-boot` ran: not after a failed or late
  check) and the node keeps running the new image, which a later reboot leaves for the previous one:
  a healthy node is not restarted for it. (Booting an entry with no tries left still starts the
  check, which fails, so the entry is not marked good; nothing reboots.)
- The waits are bounded (`torngat-trial-generator`, trial boots only): the initrd must reach
  `initrd.target` within 15 minutes of the initrd's start, and the system `boot-complete.target` (the
  check passed) within 20 minutes of the system's start (after the switch from the initrd), or the
  node reboots (`JobTimeoutSec=`, `JobTimeoutAction=`: each job is queued when its service manager
  starts, and its time counts from then, also while it waits for others, such as
  `multi-user.target`). Between `initrd.target` and the system's start (the switch to the root)
  the trial bounds do not apply: neither a hung job nor anything else there is bounded. Only a
  service manager that stops running is caught, by the hardware watchdog on a machine with one; any
  other hang there needs a power cycle. The bounds can also send a good image
  back: a root file system check (in the initrd) longer than 15 minutes, or a machine whose start
  takes longer than 20 minutes (many disks, a slow network). Outside a trial boot every wait stays as
  it is (forever for the root's device and its creation, and the recovery key prompt).
- A kernel panic reboots after 30 seconds (`panic=30`), and so does a hung kernel or service manager
  on a machine with a hardware watchdog (`RuntimeWatchdogSec=1min`, in the initrd too, which has the
  watchdog drivers; `check-usr.sh` checks both on every build). This is not tested with a watchdog
  device. A power cut during the trial also falls back. A hang without a watchdog (or in the firmware
  or boot loader) needs a power cycle.
- In a trial boot, a root that its TPM (or key file) does not unlock is reported on the console
  (`torngat: trial boot: the root was not unlocked (by tpm)`) before the reboot.

Development images (`--dev`) also have
`/usr/lib/systemd/system/torngat-boot-check.service.d/50-dev-test.conf` (written by `build.sh`): with
`torngat.test.boot-check=fail` on the signed command line, the boot check fails. A release build
stops if any file in its `/usr` holds that string (`check-usr.sh`).

Development images also carry `torngat.test.stage-stop` on their signed command line (`build.sh
--dev` adds it, and stops when a UKI it built lacks it). On such a node `torngatd host-update stage`
run with `TORNGAT_TEST_STAGE_STOP=rename`, `fsync1` or `fsync2` stops for good right after the boot
image's rename, or after the first or second sync after it, and says so on standard error, so that
`test/host-update.sh` scenario 12 can cut the power there without a debugger (the node hardening of
#144 refuses `ptrace` to root too). The stop is made only when the node's own image certificate is
a development one; a release build refuses the switch on its command line (`check-cmdline.sh`), and
so does an update check on a release node. Only `stage` reads the variable: a value that is no
point fails `stage` before it writes anything, never `cancel`. Do not leave
`TORNGAT_TEST_STAGE_STOP` exported in a root shell on a development node: every later `stage` from
that shell stops for good, holding the update lock until it is killed or the power is cut.

Do not run `bootctl install` or `bootctl update` on a node. `update` replaces the boot loader on the
ESP with the one in `/usr` when that one is newer (`systemd-bootx64.efi.signed`, which the build signs
with the image key); with the same version, as in a fresh image, it changes nothing. The boot loader
has no second copy: one that fails to start cannot fall back.

`CERT=FILE SSH_KEY=KEY KEYS=DIR image/test/trial-boot.sh IMAGE` (a `--dev` image, same environment
as `test/sealed-root.sh`) tests this: the layout; a new UKI marked good on a sealed node before and
after it is set up; the fallback after a TPM refusal (no prompt), a failed boot check, a power-off and
a power cut, and the agent's profiles in complain mode (`torngat.test.apparmor=complain`); a failed
mark-good; waits forever in the system and in the initrd; an entry with no tries
left that asks for the recovery key as a normal boot; on a machine without a TPM, a UKI marked good
and a failed check that falls back; and, with two disks, that `/efi` is the boot partition booted
from, and that a copy of the image attached later keeps it from being mounted. Each UKI marked good
runs under the agent's profiles. About 90 minutes.

`image/test/host-update.sh` is the lab test of `torngatd host-update` on a real machine that runs the
image (not a VM it starts): a trial that succeeds and one that fails, both slot directions, power cuts
during `stage`, the table and the written slot checked; with a running instance, a platform
extension update (scenario 13) and an update through the node's own restart (scenario 14). Its header says how to build the three versions it
needs from the same tree (`build.sh --version`) and what it reads from the environment.

## Extension trust

`systemd-sysext` alone merges an extension whose dm-verity root hash is signed by any key the kernel
trusts, and Debian's kernel trusts every certificate in the firmware's Secure Boot `db` (and any
certificate one of them issued), and failing that any certificate in `/etc/verity.d` or
`/run/verity.d`. So before every merge (at boot, on a restart or reload of `systemd-sysext.service`,
and by `torngat-install-extension`), `/usr/lib/torngat/check-extensions` refuses, and nothing is
merged, unless each extension is an image as `sysext/build.sh` makes it: one GPT for 512-byte
sectors as `systemd-repart` writes it (no second header that systemd could take for another sector
size, no file system at the start, a backup header and entries that say the same as the primary one's, no entry
but its three partitions), so that the kernel, which makes the partition devices systemd mounts, and
systemd, which finds the partitions and reads the signature with blkid, see the same three
partitions; a root, a verity and a signature partition, which `systemd-dissect --validate` sees too
(it mounts nothing); no file next to it that systemd would take a root hash, its signature or a hash
tree from (`NAME.roothash`, `.verity`, ...); a root hash signed by a certificate in
`/usr/lib/verity.d` itself (no chain, nothing else trusted); and data that matches that root hash,
all of it. Directory extensions are refused. The unit also sets `SYSTEMD_DISSECT_VERITY_SIDECAR=0`,
so that the merge takes nothing from such files or from extended attributes of the image
(`user.verity.roothash`, ...); `systemd-sysext` run by hand without it takes both. The signature
partition must hold exactly the JSON that `systemd-repart` writes now: a `systemd-repart` that writes
it differently makes every extension refused, so run `test/extensions.sh` when the build tools change. Nothing else merges extensions:
configuration extensions (`systemd-confext.service`) and `systemd-sysext`'s service socket are masked
in the image, and in the initrd every `systemd-sysext*` and `systemd-confext*` unit is masked too
and the two programs are removed (`build.sh` checks both with `tools/check-initrd`, in mkosi's
initrd, the first archive of the UKI's initrd section, and then in all its archives as one, which
`extract-initrd.py` writes, refusing any path under a link: a later archive can neither replace a mask
nor add a `systemd-sysext*` or `systemd-confext*` unit under a `systemd/system/` directory, nor the two
programs under `bin` or `sbin`). `check-initrd` knows these names and paths only: a later archive could
still bring code that merges extensions under another name (a program, a unit or drop-in, a
generator), which nothing here refuses; the later archives are mkosi's kernel modules and firmware,
signed in the UKI with the rest. So extensions
put next to the UKI on the boot partition (`<uki>.efi.extra.d/*.sysext.raw`, `*.confext.raw`, which
the boot loader passes on to the initrd) are not merged, before the root is opened or after.

It also sets the EFI variable `MokIgnoreDB`, so that from the next boot on the kernel leaves `db` out
of its keyrings and refuses such signatures itself. The firmware does not measure it (PCR 7 is
unchanged). The kernel reads it at its start: on the first boot, and on the boot after someone
removed it, the kernel still trusts `db`, the check alone decides, and a warning in
`journalctl -u systemd-sysext` says so; the variable is set again. Without `db` the kernel also
refuses modules signed with the image key, so an image built with `--zfs` removes the variable and
the check always decides alone. On a machine that ran an image without ZFS before, the variable is
still there at the first boot of a `--zfs` image: ZFS does not load on that boot
(`modprobe zfs`: "Key was rejected by service"; the journal says "MokIgnoreDB removed"), and loads
after one more reboot. A fallback to the previous image (see [Trial boots and
fallback](#trial-boots-and-fallback)) does not undo what the newer image did with the variable, once
its system reached the check: between two images both with or both without ZFS this changes nothing;
from a newer image without ZFS back to one with ZFS, ZFS does not load for one boot (that boot
removes the variable again); from a newer image with ZFS back to one without, the first boot after
the fallback trusts `db`, warns and sets the variable again. Root can still merge anything by hand, or remove the variable: this keeps
foreign extensions out of the boot and update paths, not out of root's hands.

`KEY=FILE image/test/extensions.sh IMAGE` (KEY: the image's signing key), same environment as the [Secure Boot test](#secure-boot-test) plus
`systemd-repart`, `erofs-utils`, `gdisk`, `mtools`, `jq`, `python3` and `strip` on the test host, tests it, with controls showing that `systemd-sysext` alone would take what is refused. At boot: an
extension signed by a certificate in `db` (on a boot where the kernel trusts `db`) and one signed by a
certificate in `/etc/verity.d`; extensions on the boot partition (not merged in the initrd); the
sealed root unlocking with and without the variable. Through a restart of the unit, which runs the
same check: a certificate issued by an authority in `db`, one in `/run/verity.d`, a directory, a name
with a space, a versioned directory, another signer's partitions where the kernel reads them, each of
the five files next to ours that systemd would take a root hash, its signature or a hash tree from;
through a reload: the first two. Through `torngat-install-extension`: all of those signers, changed
data, a changed signature partition, a file system in front of the partitions, a second partition
table for 4096-byte sectors, a backup GPT that differs from the primary one (behind a damaged primary
GPT, or an intact one), a hybrid MBR, a primary GPT that only the kernel takes (another signer's
partitions) with ours in the backup, one more entry that only the kernel takes, the five files next to
it, a file that is not a regular one or is larger than 1 GiB. A root hash in an extended attribute of
ours is ignored by the merge, and `/var/lib/extensions.mutable` is not used by it. The version rule,
with extensions it signs with KEY: no version line, a version that is not a release version, an older
one, and ours once a newer one is installed are refused; a newer one and the same again install; with
nothing merged, ours installs. The agent's AppArmor profiles: an install restarts the agent, the six
profiles in enforce mode; an extension without profiles, and one whose profiles do not load, are not
installed, and ours is put back with its profiles loaded and the agent restarted.
`image/test/zfs-db.sh IMAGE` does the `--zfs` case with an image built with `--zfs`. See
`docs/SECURITY-NOTES.md` for the limits.

## Power-loss test

`image/test/power-loss.sh IMAGE [CYCLES]` (default 10) checks that an acknowledged write survives a
power cut. It boots the image in QEMU, creates a node, and then repeats: write join-token records
through the API (1 to 4 parallel writers, each id logged as "attempted" before the request and as
"acked" only after a 2xx), `kill -9` QEMU after 3 to 20 s, reboot the same disk, and check that
`torngatd` came back by itself, every acked record exists, nothing unknown exists, the node is
`active`, `systemctl --failed` is empty and the kernel log has no filesystem errors. Any lost acked
write exits 1 and keeps the work directory.

```sh
SSH_KEY=~/.ssh/tgimg CERT=dev-signing.crt image/test/power-loss.sh image/out/torngat_<version>.raw 10
```

It needs a Debian host with KVM, qemu, swtpm, OVMF, python3-virt-firmware, jq, and an image built
with `--authorized-keys KEY.pub --dev`. The machine has Secure Boot on and trusts `CERT` alone, the
certificate the image is signed with: `torngatd init` refuses the boot log without it. `SEED`
replays the kill delays, `KEEP=1` keeps the work directory on success.

Killing QEMU loses the guest's memory (page cache, `torngatd`) and keeps what the guest already
flushed to the virtual disk. It does not cover loss of the host's cache, torn sector writes or a
TPM that loses power; see the header of the script.

A TPM counts every unclean shutdown as a failed authorization for keys without the noDA attribute
and locks them out after a few in a row, so `torngatd` could no longer load its key. The node keys
are created noDA; a lockout fails the test.

## Not done yet

- Secure Boot key enrollment through a BMC.
- The image certificate as the kernel's only trust for extensions and modules (our own kernel
  build): the kernel still trusts Debian's own keys, and with `--zfs` the firmware's `db`.
- `torngatd host-update stage` (writes an update into the other `/usr` slot and installs its UKI
  with one try) is tested on files only. It has not run on a real disk: that is the lab test.
  It needs `sfdisk` (package `fdisk`, in `mkosi.conf` for it) and `veritysetup`.
