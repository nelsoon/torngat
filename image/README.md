# Host image

Every Torngat node runs the same immutable host image, built with [mkosi](https://github.com/systemd/mkosi)
from Debian 13 packages:

| Partition | Contents |
|---|---|
| ESP | systemd-boot and a signed unified kernel image (UKI): kernel, initrd and command line |
| `usr` (erofs, read-only) | the operating system, verified block by block by dm-verity |
| `usr-verity`, `usr-verity-sig` | the verity hash tree and its signed root hash |
| `root` (LUKS2 + ext4, writable) | `/etc` and `/var`: node identity, state, installed extensions. Not in the image: the initrd creates it at first boot, on the rest of the disk, from a template in `/usr`. |

The platform itself (`torngatd` and its systemd units) is not part of `/usr`. It ships as the
**`torngat-platform` system extension**: a separate signed erofs image in
`/var/lib/extensions/`, merged over `/usr` at boot by `systemd-sysext`. Updating the platform
means replacing that one file: no new OS image, no reboot.

QEMU comes from trixie-backports (pinned in `mkosi.sandbox/etc/apt/preferences.d/qemu`).

## Build

Needs Debian 13 (or newer) with mkosi 25+, systemd-repart 257+, systemd-ukify, erofs-utils
(systemd-repart makes the erofs `/usr` and extension with it), sbsigntool, efitools, binutils,
mtools, fdisk, jq, cpio, zstd and root. Build `torngatd` first on
Debian 13, so it links against the image's libraries:

```sh
cargo build --release -p torngatd --locked
sudo image/build.sh --dev --torngatd target/release/torngatd --authorized-keys ~/.ssh/id_ed25519.pub
```

This is a lab image (`--dev`, with development keys it creates); a release build, without `--dev`,
needs the release keys (see [Signing keys](#signing-keys)). It writes
`image/out/torngat_<version>.raw` (the disk image) and `image/out/torngat-platform_<version>.raw` (the extension, also preinstalled in the image).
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

UEFI, a software TPM with an endorsement certificate, nested KVM and SSH on `localhost:2222`.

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
(changed Secure Boot keys, a `dbx` update, a new TPM), the recovery key is asked for on the console;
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

`image/test/images.sh IMAGE`, same environment, with internet access: imports the Debian 13 cloud image (checksum from
Debian's `SHA512SUMS`) through the API, and checks that a wrong checksum fails, a private address is never fetched, and
deleting the image deletes its volume; an instance boots from a boot disk made from it. With `DRIVER=zfs` (an image built
with `--zfs`) the pool is a ZFS pool, exported first so that `torngatd` imports it. `crates/agent/tests/image_tool.rs`
(as root, on a VM) checks `qemu-img` in its sandbox on loop devices; `crates/agent/tests/lvm.rs` and
`crates/agent/tests/zfs.rs` check the storage drivers.

## Recovery test

`image/test/recovery.sh IMAGE`, same environment, plus `qemu-img`, `mtools` and `sfdisk`: a Debian guest (the cloud
image with a NoCloud seed for cloud-init on its EFI partition, uploaded through the API) writes numbered records to its
data disk, each flushed before it says so on its console. Then `torngatd` is restarted (QEMU goes on), the node is
rebooted (the guest is shut down first, then started again) and its power is cut (QEMU of the node killed): each time the
instance comes back and the guest finds every record it acknowledged. `DRIVER=zfs` as above. About 10 minutes.

## Hardware test

`image/test/hardware.sh IMAGE`, same environment: boots on emulated server disk controllers and network
cards, unlocks the root with a USB keyboard, checks drivers, firmware files and microcode.

## Set up a node

The image boots with the platform installed but idle. On the first node:

```sh
torngat-enroll-secure-boot    # see above; then reboot
torngat-seal-root             # shows the recovery key
torngatd init --name n1       # creates the cluster; node key in the TPM
systemctl start torngatd
```

On the others, the same two, then `torngatd join --name <name> --controller <host> --token-file <file>` then
`systemctl start torngatd`. From then on `torngatd.service` starts at every boot.

## Update the platform

```sh
torngat-install-extension torngat-platform_<new>.raw
```

It replaces `/var/lib/extensions/torngat-platform.raw`, re-merges the extensions and restarts
`torngatd`. Running instances are separate processes and keep running while `torngatd` restarts.
An image not signed with this image's certificate is refused before anything changes; if the new
image does not merge for another reason (another OS version, damaged), the previous extension is
put back. Do not copy files into `/var/lib/extensions` by hand: `systemd-sysext`
refuses the whole merge when any one image there is bad, which would leave the node without the
platform until the file is removed.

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
initrd, the first archive of the UKI's initrd section; it reads no other, and the later ones are expected to hold only kernel modules and firmware), so extensions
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
after one more reboot. Root can still merge anything by hand, or remove the variable: this keeps
foreign extensions out of the boot and update paths, not out of root's hands.

`image/test/extensions.sh IMAGE`, same environment as the [Secure Boot test](#secure-boot-test) plus
`systemd-repart`, `erofs-utils`, `gdisk`, `mtools`, `jq` and `python3` on the test host, tests it, with controls showing that `systemd-sysext` alone would take what is refused. At boot: an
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
ours is ignored by the merge, and `/var/lib/extensions.mutable` is not used by it.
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
SSH_KEY=~/.ssh/tgimg image/test/power-loss.sh image/out/torngat_<version>.raw 10
```

It needs a Debian host with KVM, qemu, swtpm, jq, and an image built with `--authorized-keys
KEY.pub --dev`. `SEED` replays the kill delays, `KEEP=1` keeps the work directory on success.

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
- A/B updates of the image itself (systemd-sysupdate).
