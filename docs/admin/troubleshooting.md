# Troubleshooting

| Symptom | Meaning | What to do |
|---|---|---|
| `access denied` from the firmware | the image is not signed with an enrolled key | enroll the key, or use the right image (`--dev` images have their own key) |
| Asks for a recovery key or passphrase at boot | the TPM refused | [changes](changes.md), then [reseal](disk-encryption.md#resealing). Unexpected: suspect tampering |
| Stops with "the root account is locked" | the boot failed; there is no emergency shell, on purpose | read the messages above it |
| `make-root: the root partition is missing or not encrypted` | something replaced the root | check the disk |
| `make-root: ... root.key ... is damaged` | the only key of a node without a TPM | restore it from its backup |
| `make-root: two copies of this image are attached` | a stick or second disk has the same image | remove it, reboot |
| `esp-check: 2 partitions have the boot partition's UUID` | a stick or disk with a copy of the image was attached | remove it |
| `torngat: this image failed its trial boot: rebooting into the previous one` | a new version did not come up healthy | nothing: the node runs the previous version; find out why before trying it again |
| `torngat: trial boot: the root was not unlocked`, then the message above | the TPM did not unlock the disk for the new version | nothing: the node runs the previous version; find out why (changed Secure Boot keys, a firmware update) before trying it again |
| After a new version, the node runs the previous one again, with no "failed its trial boot" message | the new version did not finish starting in time (15 minutes to unlock the disk, 20 minutes for the rest), so the node restarted | on the node, `journalctl -b -1` shows what the new version was waiting for (a job that "timed out"); with no log, it stopped before the disk was unlocked: watch the console on the next try. A long disk check or a slow start can cause this too |
| `torngatd host-update stage`: "no target is set for this node", or "the files are version X, the target of this node is Y" | the command writes only the version an administrator set for the node | `torngat node set-host-version <node> <version>` with the version of the files, then run it again |
| `torngatd host-update stage`: "cannot learn this node's target version" | the controller does not answer, is too old to know targets, or the node is not in service; nothing was written | fix that, then run it again |
| `torngatd host-update stage`: "the files are refused: the UKI's PCR policy key is not the running one" (or another refusal) | the files are not signed for this node's image: another PCR policy key or another image certificate | use the files built with the keys of the image the node runs; nothing was written |
| `torngat node list` shows `FAILED <version>` and `torngatd host-update stage` was interrupted | the write of that version did not finish; the node still runs its previous version | run `torngatd host-update stage` again with the same files |
| `torngat: this image passed its boot check but could not be marked good` | the boot partition could not be written | check the disk; the next reboot starts the previous version |
| `make-root: cannot tell whether there is a TPM` | firmware problem | check the firmware settings |
| `make-root: line N failed` | often a TPM that does not work | check the TPM in the firmware |
| Asks for a passphrase, on a node without a TPM | its key file is gone, or a TPM was turned on | restore the file, or turn the TPM off |
| `root-barrier: ...` | the TPM could not be written to, or the disk header was changed | suspect tampering |
| `torngatd init`: root "is not sealed" | `torngat-seal-root` was not run | run it |
| `torngat-seal-root`: "Secure Boot is not on" | | enroll the key and turn it on |
| ... "made before Secure Boot was on" | the key was enrolled in another way than with our tool | in Setup Mode, run `torngat-enroll-secure-boot` |
| ... "code signed by others" | an option ROM or another loader ran | it names the signer; turn [option ROMs](hardware.md#option-roms) off, reboot |
| ... "PCR 12 is not zero" | something changed the kernel command line | find what (firmware, BMC); suspect tampering |
| ... "does not match PCR 7" | the firmware's event log is wrong | firmware update; suspect tampering |
| ... "unexpected key slots" | someone added a key to the disk | reinstall |
| ... "a factory reset is requested" | | reboot first: it makes the root anew |
| `torngat-enroll-secure-boot`: "no db entries" | the vendor keys were cleared too | restore the factory keys, then clear only the platform key |
| ... "already set up" | enrolling would erase the node | reinstall it |
| `torngat-install-extension`: "is not an extension signed for this image", after `check-extensions: <file>: not signed by a certificate of this image` | the file is not the platform extension for this image: another key (release or development) | get the extension of the same release as the image, and check its [checksum](changes.md#verify-a-download) |
| ... after `check-extensions: <file>:` "its data does not match its signed root hash", "unexpected signature partition", "not a GPT image, or not only one", "unexpected partition table (not one GPT as systemd-repart writes it)", "not 3 partitions" or another reason | the file is damaged or was changed | download it again and check its [checksum](changes.md#verify-a-download) |
| `torngat-install-extension`: "is not a regular file" or "is larger than 1 GiB: not an extension" | the name is not the downloaded extension file | give it the `torngat-platform_<version>.raw` file itself |
| ... "/var/lib/extensions/torngat-platform.<name> next to the extension: remove it first" | a file was put next to the extension by hand (`.roothash`, `.roothash.p7s`, `.usrhash`, `.usrhash.p7s` or `.verity`) | remove that file, then run the command again |
| `torngatd` missing after a boot; `journalctl -u systemd-sysext` shows `check-extensions: <file>: ...` (one of the reasons above, `check-extensions: <name>: not an image file named after it`, or `<file>: <other file> next to it: only what the image holds is checked`) | a file or directory was put in `/var/lib/extensions`, `/etc/extensions` or `/run/extensions` by hand | remove it, then `torngat-install-extension` the right extension |
| `journalctl -u systemd-sysext`: "the kernel trusts the firmware's Secure Boot certificates on this boot" | expected on the first boot; later, someone or another system removed `MokIgnoreDB` | nothing: it is set again, extensions are checked anyway. At every boot: the firmware does not keep the variable |
| ... "cannot set MokIgnoreDB" | the firmware refused the variable | firmware update; extensions are checked anyway |
| `the TPM refused the node key` | TPM cleared or replaced | join again as the message says, under a new name. A controller: [restore](backup.md) a backup |
| `node name is already in use` | the name was used before | another `--name` |
| `torngatd` does not start: `/var/lib/torngat/store/cluster: not a cluster uid file` | the file that names this cluster is damaged: a bad disk, or someone edited it (it is written whole or not at all, so a crash does not cause this) | check the disk, and put the file back from a file-system copy of `/var/lib/torngat/store` if you have one (backups do not hold it). Without a copy, [restore](backup.md#restore) a backup: this loses every change made since that backup and gives a new cluster identity. Do not remove the damaged file: the store then refuses to open (see the next row) |
| `torngatd` does not start: `/var/lib/torngat/store/cluster: the store is initialized but has no cluster uid file` | most often the controller's data was made by a release before this one, which did not write this file. Otherwise the file was removed or lost, or the store was copied without it | for data made by an earlier release: with that older release make a [backup](backup.md), stop the controller, then with this release [restore](backup.md#restore) it. Nothing is lost when the backup is made just before the restore (the controller stopped in between); restoring an older backup loses every change made since it. A restored controller is a new cluster identity. Otherwise put the file back from a file-system copy of the store directory. Do not make a new one by hand: the controller never gives an existing store a new identity. With no copy, [restore](backup.md#restore) a backup, which loses every change made since that backup |
| `torngatd` does not start: `the replica's stored snapshot: snapshot data has no format version` (or `snapshot format N is unknown to this release`) | the store was written by another version of torngat: most often a release before this one (the usual case after an upgrade), or a newer one | for data made by an earlier release: with that older release make a [backup](backup.md), stop the controller, then with this release [restore](backup.md#restore) it. Nothing is lost when the backup is made just before the restore (the controller stopped in between); restoring an older backup loses every change made since it. A restored controller is a new cluster identity. For data from a newer version, start that version again. The data is untouched |
| `torngatd` does not start: `/var/lib/torngat/store/cluster: cluster file version "N" is unknown to this release` | a newer version of torngat wrote it, and an older one was started | start the newer version again. Do not remove the file |
| `platform.key` is missing, malformed, or not this cluster's | the file was lost, damaged or replaced | put the right file back: the volumes depend on it ([storage](storage.md#volume-keys)) |
| `no record of their platform key` | the store was changed or damaged | suspect tampering; do not make a new platform key |
| `there is no recovery code` | the cluster was made before they existed | [make one](backup.md#recovery-code) |
| `wrong recovery code, or a damaged or forged backup` | | check the file; a code made later does not open earlier backups |
| `vgs` shows nothing | the disk is not in LVM's list, on purpose | [storage](storage.md#nothing-is-opened-by-itself) |
| `modprobe zfs`: "Key was rejected" | the module was not signed by this image's key, or the key is not enrolled; or the first boot of an image with ZFS on a machine that ran one without, also after a failed update to an image without ZFS, when the node falls back to the image with ZFS (`journalctl -u systemd-sysext`: "MokIgnoreDB removed") | rebuild the image; enroll the key; after "MokIgnoreDB removed", reboot once more ([storage](storage.md#build-an-image-with-zfs)) |
| `zpool import`: "in use from another system" | another machine had the pool, or the root was made anew | [storage](storage.md#nothing-is-opened-by-itself) |
| a pool: `no storage driver on this node` | a ZFS pool on a node whose image was built without ZFS (no `zfs` and `zpool` tools) | use an image built with `--zfs` ([storage](storage.md#build-an-image-with-zfs)) |
| a pool: `no such volume group` | `source` names no volume group that the node sees | `vgs`; a disk made elsewhere needs `lvmdevices --adddev` ([storage](storage.md#nothing-is-opened-by-itself)) |
| a pool: `carries another mark` | the volume group is another pool's, or another cluster's | `vgs -o vg_tags`; remove the old tag with `vgchange --deltag` only if nothing uses it any more |
| a volume: `the volume is in use` | something has it open | `dmsetup info`, `fuser`; nothing outside Torngat should open it |
| a pool: `volume(s) on the storage that the platform does not know` | left by a deleted cluster, a restore, or by hand | look at them; Torngat never deletes them |
| a volume: `the encryption header is gone` or `unknown data where the encryption header goes` | the start of the device was overwritten | the data cannot be read; delete the volume |
| a volume: `key refused` | the node is not active, or no instance on it uses the volume | [nodes](nodes.md) |
| an instance: `instances need the agent to run as root` | `torngatd` was started by hand as another user | run it as root, or through its service |
| an instance: `qemu failed to start: ...` | QEMU's last messages follow | `journalctl -u torngat-vm-<uid>` |
| controller log: `an instance does not decode: this node's assignments are held` | a stored instance cannot be read (damaged, or written by another version); its node gets no new assignments, its running instances go on | the log names the key; restore it from a [backup](backup.md) or delete it |
| `/dev/kvm` missing | virtualization is off | turn it on in the firmware |

To look at a node: `journalctl -b`, `systemctl --failed`, `bootctl status`, `systemd-cryptenroll <root
partition>` (a sealed root has one `recovery` and one `tpm2` slot, nothing else).
