#!/usr/bin/env bash
# Trial boot test for the host image: boot counting, the boot check and the fallback.
#
#   SSH_KEY=KEY CERT=FILE KEYS=DIR image/test/trial-boot.sh IMAGE
#
# An image being tried is a UKI with a boot counter on the ESP (torngat_<newer version>+1.efi), as an
# update installs it: systemd-boot boots the newest entry and counts the try, and the next boot starts
# the previous one unless this one was marked good. Here the new UKIs are the image's own with a newer
# version and a test option on their command line, signed with the same keys: they boot the same
# /usr (writing the other slot is the update's part).
#
# 1. Layout: two /usr slots, B empty and the size of A; the ESP mounted on /efi when used; panic=30,
#    the runtime watchdog; the boot loader is not updated from /usr.
# 2. On a sealed node that is not set up yet, a new UKI is marked good (torngatd is not required).
# 3. On a sealed node that is set up, a new UKI boots without a prompt, passes torngat-boot-check
#    and is marked good (its counter is gone).
# 4. A UKI whose TPM policy is signed by another key: no recovery key prompt; it reboots by itself
#    into the previous UKI, and stays marked bad.
# 5. A UKI whose boot check fails (the development images' switch): it reboots into the previous one.
#    So does one whose agent's profiles are loaded in complain mode (torngat.test.apparmor=complain,
#    the development images' AppArmor switch, H5): the boot check says so. Every trial boot that is
#    marked good runs under the profiles: the six in enforce mode, the agent under its own.
# 6. A power-off during the trial boot stays a power-off, and the next boot is the previous UKI. So
#    does a power cut.
# 7. A UKI with no tries left, booted again (the only entry, as when chosen in the boot menu), is a
#    normal boot: a TPM refusal asks for the recovery key.
# 8. A machine without a TPM: the root opened with its key file passes the boot check, and a failed
#    check falls back.
# 9. A trial boot that waits forever, in the system or in the initrd (a mount whose device never
#    comes), reboots after its bound (20 and 15 minutes) into the previous UKI.
# 10. A trial boot whose image cannot be marked good (the ESP read-only) says so on the console and
#    keeps running; the next boot is the previous UKI.
# 11. Two disks: /efi is the boot partition booted from, not another one; a copy of the image attached
#    later (same partition UUIDs) makes the mount of /efi refused.
# About 90 minutes.
# Outside a trial boot a TPM refusal still asks for the recovery key: sealed-root.sh.
#
# Run it as a normal user. Needs what sealed-root.sh needs. Environment: see there (KEYS too), and an
# image built with --dev.
set -euo pipefail
img=${1:?usage: trial-boot.sh IMAGE}
: "${SSH_KEY:?set SSH_KEY to the private key of the image root user}"
here=$(cd "$(dirname "$0")" && pwd)
cert=$(realpath "${CERT:?set CERT to the certificate the image is signed with}")
keys=$(realpath "${KEYS:?set KEYS to a directory with the dev signing keys}")
port=${SSH_PORT:-2222}
. "$here/lib.sh"

# The image as built: the ESP, slot A, slot B (empty), each of three partitions.
usr=8484680C-9521-48C6-9C11-B0720656F69E
/usr/sbin/sfdisk -J "$img" | jq -r '.partitiontable.partitions[] | "\(.type) \(.size) \(.name)"' >"$work/parts"
mapfile -t parts <"$work/parts"
[ "${#parts[@]}" = 7 ] || fail "the image has ${#parts[@]} partitions, not 7"
read -r type a_size label <<<"${parts[1]}"
[ "$type" = "$usr" ] && [[ $label == torngat_* ]] || fail "partition 2 is not /usr slot A: ${parts[1]}"
read -r type b_size label <<<"${parts[4]}"
[ "$type $b_size $label" = "$usr $a_size _empty" ] || fail "partition 5 is not an empty slot B: ${parts[4]}"
echo "ok: two /usr slots, B empty"

# The UKIs to try, from the image's own: version V.1 (newer), a test option naming each.
esp_of() { echo "$1@@$(/usr/sbin/sfdisk -J "$1" | jq '.partitiontable.partitions[0].start * 512')"; }
mdir -b -i "$(esp_of "$img")" ::/EFI/Linux >"$work/ukis"
[ "$(wc -l <"$work/ukis")" = 1 ] || fail "not one UKI on the ESP: $(cat "$work/ukis")"
uki=$(cat "$work/ukis")
mcopy -n -i "$(esp_of "$img")" "$uki" "$work/uki.efi"
for s in linux initrd osrel uname cmdline; do
  objcopy -O binary --only-section=".$s" "$work/uki.efi" "$work/uki.$s"
done
for s in osrel uname cmdline; do tr -d '\0' <"$work/uki.$s" >"$work/uki.tmp"; mv "$work/uki.tmp" "$work/uki.$s"; done
old=$(sed -n 's/^IMAGE_VERSION=//p' "$work/uki.osrel" | tr -d '"')
[ -n "$old" ] || fail "no IMAGE_VERSION in the UKI"
new=$old.1
sed -i "s/^IMAGE_VERSION=.*/IMAGE_VERSION=$new/" "$work/uki.osrel"
make_uki() { # NAME PCR-KEY [MORE COMMAND LINE]
  printf '%s torngat.test.trial=%s %s' "$(cat "$work/uki.cmdline")" "$1" "${3:-}" >"$work/$1.cmdline"
  /usr/lib/systemd/ukify build --linux "$work/uki.linux" --initrd "$work/uki.initrd" \
    --cmdline "@$work/$1.cmdline" --os-release "@$work/uki.osrel" --uname "$(cat "$work/uki.uname")" \
    --pcr-private-key "$2" --phases enter-initrd --pcr-banks sha256 --no-sign-kernel \
    --secureboot-private-key "$keys/dev-signing.key" --secureboot-certificate "$keys/dev-signing.crt" \
    --output "$work/$1.efi" >"$work/ukify.log" 2>&1 || { tail -5 "$work/ukify.log" >&2; fail "ukify"; }
}
make_uki good "$keys/dev-pcr.key"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/other-pcr.key" 2>/dev/null
make_uki other-pcr "$work/other-pcr.key"
make_uki check-fails "$keys/dev-pcr.key" torngat.test.boot-check=fail
make_uki complain "$keys/dev-pcr.key" torngat.test.apparmor=complain
# Waits forever for a device that never comes, as for the root's: a mount that the system needs
# (local-fs.target), and one that initrd.target needs (ordered by its options only: a mount before
# local-fs.target in the initrd would make an ordering cycle with make-root).
hang=/dev/disk/by-partlabel/torngat-test-none
make_uki hang-system "$keys/dev-pcr.key" \
  "systemd.mount-extra=$hang:/mnt/torngat-test:ext4:x-systemd.device-timeout=infinity"
hang_options=nofail,x-systemd.device-timeout=infinity,x-systemd.required-by=initrd.target,x-systemd.before=initrd.target
make_uki hang-initrd "$keys/dev-pcr.key" "rd.systemd.mount-extra=$hang:/run/torngat-test:ext4:$hang_options"

# On the disk of the machine started last ($dir).
disk() { esp_of "$dir/disk.raw"; }
try() { mcopy -i "$(disk)" "$work/$1.efi" "::/EFI/Linux/torngat_$new+1.efi"; } # NAME
# The UKIs on the ESP, apart from the original one.
others() { mdir -b -i "$(disk)" ::/EFI/Linux | grep -vxF "$uki" | sed 's|.*/||' | xargs; }
no_prompt() { # WHAT
  ! grep -saqi 'enter recovery key\|enter passphrase' "$dir/serial.log" || fail "$1: asked for a key"
}
trial() { guest 'grep -o "torngat\.test\.trial=[a-z-]*" /proc/cmdline' 2>/dev/null; }
unlocked() { guest cat /run/torngat/root-unlock; }
# Waits for the node to be up on the original UKI; it may come up on the one tried first.
expect_previous() { # WHAT [SECONDS]
  local _
  for _ in $(seq $((${2:-300} / 2))); do
    alive
    no_prompt "$1"
    if [ -z "$(trial)" ] && guest true 2>/dev/null; then echo "ok: $1: back on the previous UKI"; return; fi
    sleep 2
  done
  fail "$1: not back on the previous UKI (see $dir/serial.log)"
}
# Boots the new UKI tried (VARS for start) and waits for it to be marked good. UNLOCK: how the root
# must have been opened.
expect_good() { # VARS UNLOCK WHAT
  REUSE=1 start "${dir##*/}" "$1"
  expect_up "$3"
  no_prompt "$3"
  [ "$(trial)" = torngat.test.trial=good ] || fail "$3: the new UKI was not booted: $(guest cat /proc/cmdline)"
  [ "$(unlocked)" = "$2" ] || fail "$3: root opened by $(unlocked)"
  for _ in $(seq 90); do
    [ "$(guest systemctl is-active systemd-bless-boot.service)" = active ] && break
    sleep 2
  done
  [ "$(guest systemctl is-active torngat-boot-check.service systemd-bless-boot.service | xargs)" = "active active" ] ||
    fail "$3: the new UKI was not marked good"
  guest test -e "/efi/EFI/Linux/torngat_$new.efi" || fail "$3: the new UKI keeps its counter: $(guest ls /efi/EFI/Linux)"
  under_profiles "$3"
  no_failed_units
  shut_down
  [ "$(others)" = "torngat_$new.efi" ] || fail "$3: after the trial: $(others)"
}
# A failed check (or one not done in time) is not reported as a failed mark-good: systemd-bless-boot
# never ran.
not_blessed_report() { # WHAT
  ! grep -aq 'could not be marked good' "$dir/serial.log" || fail "$1: reported as a failed mark-good"
}
# The new UKI was refused (its counter used): remove it.
expect_bad() { # WHAT
  [ "$(others)" = "torngat_$new+0-1.efi" ] || fail "$1: $(others)"
  mdel -i "$(disk)" "::/EFI/Linux/torngat_$new+0-1.efi"
}

virt-fw-vars -i /usr/share/OVMF/OVMF_VARS_4M.ms.fd -o "$work/setup.fd" -d PK \
  >"$work/vars.log" 2>&1 || { cat "$work/vars.log" >&2; fail "virt-fw-vars"; }
start node "$work/setup.fd"
expect_up "first boot"
guest torngat-enroll-secure-boot >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "enrollment"; }
shut_down
REUSE=1 start node "$work/setup.fd"
expect_up "after enrollment"
expect_enforced
recovery=$(guest torngat-seal-root 2>"$work/seal.err") || { cat "$work/seal.err" >&2; fail "sealing"; }
recovery=$(grep -oE '[a-z]{8}(-[a-z]{8}){7}' <<<"$recovery") || fail "no recovery key shown"
shut_down

try good
expect_good "$work/setup.fd" tpm "trial boot of a node not set up"
mdel -i "$(disk)" "::/EFI/Linux/torngat_$new.efi"
echo "ok: a node not set up: the new UKI is marked good"

REUSE=1 start node "$work/setup.fd"
expect_up "sealed"
guest test ! -e /var/lib/torngat/node.json || fail "the node was set up already"
fp=$(admin_key "$work/admin.pem") || fail "making the administrator's key"
guest torngatd init --roles controller,compute --name n1 --peer-address "$peer_address" --admin-key "$fp" >"$work/init.log" 2>&1 || { tail -5 "$work/init.log" >&2; fail "init"; }
guest systemctl start torngatd || fail "starting torngatd"
# The root is made at first boot, after both slots.
[ "$(guest "cat /sys/class/block/\$(basename $dev)/partition")" = 8 ] ||
  fail "the root is not the partition after the slots"
[ "$(guest cat /proc/sys/kernel/panic)" = 30 ] || fail "no panic=30"
[ "$(guest systemctl show -P RuntimeWatchdogUSec)" = 1min ] || fail "no runtime watchdog"
# The boot loader is not updated in place; the sysupdate timers would install into the empty slot
# (_empty) whatever /etc/sysupdate.d names, and reboot. Not in /usr, and masked.
masked="systemd-boot-update.service systemd-sysupdate.timer systemd-sysupdate-reboot.timer"
[ "$(guest systemctl is-enabled $masked | xargs)" = "masked masked masked" ] &&
  [ "$(guest systemctl is-active $masked | xargs)" = "inactive inactive inactive" ] ||
  fail "not masked, or active: $(guest systemctl is-enabled $masked | xargs)"
for u in $masked; do
  guest test ! -e "/usr/lib/systemd/system/$u" || fail "$u is in /usr"
  if out=$(guest systemctl start "$u" 2>&1) || [[ $out != *" is masked"* ]]; then fail "$u could be started: $out"; fi
done
# torngatd does not see the boot partition (root.key on a node without a TPM).
guest 'ls /efi/EFI >/dev/null && ! nsenter -t "$(systemctl show -P MainPID torngatd)" -m -- ls /efi/EFI >/dev/null 2>&1' ||
  fail "torngatd can read /efi"
options=$(guest 'ls /efi/EFI/Linux >/dev/null && findmnt -t vfat -no OPTIONS /efi') || fail "no ESP on /efi"
[[ ,$options, == ,rw,nosuid,nodev,noexec,*,fmask=0077,dmask=0077,* ]] || fail "ESP mount options: $options"
[ "$(unlocked)" = "tpm or recovery key" ] || fail "outside a trial boot: $(unlocked)"
# Outside a trial boot nothing pulls the check in.
[ "$(guest systemctl is-active torngat-boot-check.service)" = inactive ] || fail "boot check outside a trial boot"
no_failed_units
echo "ok: sealed node set up; the ESP, panic=30, the watchdog, no boot loader update"
shut_down

try good
expect_good "$work/setup.fd" tpm "trial boot"
REUSE=1 start node "$work/setup.fd"
expect_up "the new UKI, once good"
[ "$(trial)" = torngat.test.trial=good ] || fail "the good UKI is not the default"
[ "$(unlocked)" = "tpm or recovery key" ] || fail "a UKI marked good booted as a trial"
shut_down
mdel -i "$(disk)" "::/EFI/Linux/torngat_$new.efi"
echo "ok: a new UKI boots without a prompt, passes the boot check and is marked good"

try other-pcr
REUSE=1 start node "$work/setup.fd"
expect_previous "a TPM policy signed by another key"
grep -aq 'failed its trial boot' "$dir/serial.log" || fail "the fallback was not the trial boot's"
# It failed in the initrd: the trial's initrd set its bound, its system never did. (The audit
# record of the unit's failure is not reliable on the console: the kernel rate-limits them.)
sed -n '1,/failed its trial boot/p' "$dir/serial.log" >"$work/until-fallback"
grep -aq 'initrd.target must be reached' "$work/until-fallback" &&
  ! grep -aq 'boot-complete.target must be reached' "$work/until-fallback" || fail "the root was not refused in the initrd"
# And what failed there is the TPM's unlock of the root (unlock-root says so before the fallback).
grep -aqF 'torngat: trial boot: the root was not unlocked (by tpm)' "$work/until-fallback" ||
  fail "the root was not refused"
shut_down
expect_bad "after the TPM refusal"

try check-fails
REUSE=1 start node "$work/setup.fd"
expect_previous "a failed boot check"
grep -aq 'failed its trial boot' "$dir/serial.log" || fail "the fallback was not the trial boot's"
# The trial boot's journal (the one before this boot).
guest "journalctl -b -1 -o cat | grep -q 'torngat-boot-check.service: Triggering OnFailure'" ||
  fail "the boot check did not fail"
not_blessed_report "a failed boot check"
! grep -aq 'the root was not unlocked' "$dir/serial.log" || fail "a failed boot check: the root was refused"
shut_down
expect_bad "after the failed boot check"

try complain
REUSE=1 start node "$work/setup.fd"
# The boot check waits for enforce mode until its own bound (TimeoutStartSec=15min) runs out.
expect_previous "the agent's profiles in complain mode" $((900 + 600))
grep -aq 'failed its trial boot' "$dir/serial.log" || fail "complain mode: the fallback was not the trial boot's"
guest "journalctl -b -1 -o cat | grep -qF \"the agent's profiles to be loaded in enforce mode\"" ||
  fail "complain mode: the boot check did not fail for the profiles' mode"
not_blessed_report "the agent's profiles in complain mode"
shut_down
expect_bad "after the profiles in complain mode"

# Powered off while the boot check runs (it needs 30 s): stopping it must not turn into a reboot.
try good
REUSE=1 start node "$work/setup.fd"
expect_up "trial boot to power off"
[ "$(trial)" = torngat.test.trial=good ] || fail "power-off: the new UKI did not boot"
[ "$(guest systemctl is-active systemd-bless-boot.service)" != active ] || fail "power-off: marked good already"
# QEMU runs without -no-reboot: a guest that reboots keeps it running, and shut_down fails. And the
# console has one boot only.
shut_down
[ "$(grep -ac 'Linux version' "$dir/serial.log")" = 1 ] || fail "power-off: the guest booted again"
REUSE=1 start node "$work/setup.fd"
expect_previous "a power-off during the trial boot"
shut_down
expect_bad "after the power-off"

try good
REUSE=1 start node "$work/setup.fd"
for _ in $(seq 60); do
  alive
  [ -z "$(trial)" ] || break
  sleep 2
done
[ "$(trial)" = torngat.test.trial=good ] || fail "power cut: the new UKI did not boot"
[ "$(guest systemctl is-active systemd-bless-boot.service)" != active ] || fail "power cut: marked good already"
kill -9 "$(cat "$dir/qemu.pid")"
stop
REUSE=1 start node "$work/setup.fd"
expect_previous "a power cut during the trial boot"
shut_down
expect_bad "after the power cut"

# The ESP read-only when the image is to be marked good: it is not, the console says so, the node
# keeps running the new UKI, and the next boot is the previous one.
try good
REUSE=1 start node "$work/setup.fd"
expect_up "trial boot, ESP read-only"
guest 'ls /efi/EFI >/dev/null && mount -o remount,ro /efi' || fail "remounting /efi read-only"
for _ in $(seq 60); do
  grep -aq 'could not be marked good' "$dir/serial.log" && break
  sleep 2
done
grep -aq 'could not be marked good' "$dir/serial.log" || fail "a failed mark-good was not reported"
[ "$(guest systemctl is-active torngat-boot-check.service)" = active ] || fail "ESP read-only: the check did not pass"
[ "$(trial)" = torngat.test.trial=good ] || fail "ESP read-only: rebooted"
shut_down
REUSE=1 start node "$work/setup.fd"
expect_previous "an image not marked good"
shut_down
expect_bad "after the failed mark-good"

# Waits forever: the bounds reboot (no emergency mode, so no message of ours; not before the bound).
hang() { # NAME WHAT SECONDS BOUND-MESSAGE
  local t0
  try "$1"
  t0=$SECONDS
  REUSE=1 start node "$work/setup.fd"
  expect_previous "$2" $(($3 + 600))
  ((SECONDS - t0 >= $3)) || fail "$2: back after $((SECONDS - t0)) s, before the bound"
  ! grep -aq 'failed its trial boot' "$dir/serial.log" || fail "$2: it failed instead of waiting"
  grep -aqF "$4" "$dir/serial.log" || fail "$2: no bound set"
  not_blessed_report "$2"
  # The system's journal (kept on the root) says why: the job timed out. The initrd's is gone.
  [[ $4 != boot-complete.target* ]] || guest "journalctl -b -1 -o cat | grep -q 'boot-complete.target.*timed out'" ||
    fail "$2: no job timeout in the trial boot's journal"
  shut_down
  expect_bad "after: $2"
}
hang hang-system "a trial boot waiting forever in the system" 1200 'boot-complete.target must be reached within 20min'
hang hang-initrd "a trial boot waiting forever in the initrd" 900 'initrd.target must be reached within 15min'

# No tries left: the only entry (the original set aside), with a TPM policy that the TPM refuses.
mren -i "$(disk)" "$uki" "$uki.off"
mcopy -i "$(disk)" "$work/other-pcr.efi" "::/EFI/Linux/torngat_$new+0-1.efi"
REUSE=1 start node "$work/setup.fd"
expect_locked "no tries left"
printf %s "$recovery" | type_line
expect_up "no tries left, recovery key"
[ "$(trial)" = torngat.test.trial=other-pcr ] || fail "no tries left: another UKI was booted"
[ "$(unlocked)" = "tpm or recovery key" ] || fail "no tries left: booted as a trial"
echo "LoaderBootCountPath: $(guest 'cat /sys/firmware/efi/efivars/LoaderBootCountPath-* | tail -c +5 | tr -d "\0"')"
# systemd-bless-boot's generator still starts the check (the variable is set), which cannot vouch for a
# root opened with the recovery key: the entry is not marked good, and nothing reboots.
sleep 40
[ "$(trial)" = torngat.test.trial=other-pcr ] || fail "no tries left: rebooted"
[ "$(guest systemctl is-active systemd-bless-boot.service)" != active ] || fail "no tries left: marked good"
not_blessed_report "no tries left"
shut_down
# systemd-boot counted this boot too (+0-2).
[[ " $(others) " == *" torngat_$new+0-2.efi "* ]] || fail "no tries left: $(others)"
mdel -i "$(disk)" "::/EFI/Linux/torngat_$new+0-2.efi"
mren -i "$(disk)" "$uki.off" "$uki"
echo "ok: an entry with no tries left boots as a normal boot (the recovery key is asked for)"
done_with

# A machine without a TPM: the root's key file on the ESP.
NO_TPM=1 start no-tpm ""
expect_up "no TPM, first boot"
shut_down
try good
NO_TPM=1 expect_good "" key-file "no TPM, trial boot"
mdel -i "$(disk)" "::/EFI/Linux/torngat_$new.efi"
echo "ok: no TPM: the new UKI is marked good"
try check-fails
NO_TPM=1 REUSE=1 start no-tpm ""
expect_previous "no TPM, a failed boot check"
grep -aq 'failed its trial boot' "$dir/serial.log" || fail "no TPM: the fallback was not the trial boot's"
shut_down
expect_bad "no TPM, after the failed boot check"
done_with

# Two disks, the second with an ESP of its own (another UUID): /efi is the one booted from. A copy of
# the image attached later (an installation stick: the same partition UUIDs): /efi is not mounted.
truncate -s 64M "$work/other.raw"
printf 'label: gpt\n,,U\n' | /usr/sbin/sfdisk -q "$work/other.raw"
truncate -s 60M "$work/other-esp.raw"
/usr/sbin/mkfs.vfat -n OTHER "$work/other-esp.raw" >/dev/null
dd if="$work/other-esp.raw" of="$work/other.raw" bs=1M seek=1 conv=notrunc status=none
other=$(/usr/sbin/sfdisk -J "$work/other.raw" | jq -r '.partitiontable.partitions[0].uuid | ascii_downcase')
cp --sparse=always "$img" "$work/copy.raw"
# Attaches the copy read-only to the PCIe port left free for it (QMP: q35's root bus has no hotplug).
attach_copy() {
  python3 - "$work/qmp" "$work/copy.raw" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
f = s.makefile("rw")
f.readline()
for c in [{"execute": "qmp_capabilities"},
          {"execute": "blockdev-add", "arguments": {"node-name": "copy", "driver": "raw", "read-only": True,
              "file": {"driver": "file", "filename": sys.argv[2], "read-only": True}}},
          {"execute": "device_add", "arguments": {"driver": "virtio-blk-pci", "drive": "copy", "bus": "copyport"}}]:
    f.write(json.dumps(c) + "\n")
    f.flush()
    while True:
        r = json.loads(f.readline())
        if "return" in r or "error" in r:
            break
    if "error" in r:
        sys.exit(str(r))
PY
}
qemu_args=(-drive "file=$work/other.raw,if=none,id=other,format=raw" -device virtio-blk-pci,drive=other
  -device pcie-root-port,id=copyport,chassis=1 -qmp "unix:$work/qmp,server=on,wait=off")
start two ""
expect_up "two disks"
booted=$(guest /usr/lib/torngat/loader-var LoaderDevicePartUUID | tr 'A-F' 'a-f') || fail "no LoaderDevicePartUUID"
mounted=$(guest 'ls /efi/EFI >/dev/null && blkid -p -s PART_ENTRY_UUID -o value "$(findmnt -no SOURCE -t vfat /efi)"') ||
  fail "two disks: no ESP on /efi"
[ "$mounted" = "$booted" ] && [ "$mounted" != "$other" ] || fail "two disks: /efi is $mounted, booted from $booted"
echo "ok: two disks: /efi is the boot partition booted from"
guest systemctl stop efi.mount || fail "unmounting /efi"
attach_copy || fail "attaching the copy"
for _ in $(seq 30); do
  [ "$(guest "lsblk -rno PARTUUID | grep -cixF $booted")" = 2 ] && break
  sleep 1
done
[ "$(guest "lsblk -rno PARTUUID | grep -cixF $booted")" = 2 ] || fail "a copy attached: not seen"
if guest ls /efi/EFI >/dev/null 2>&1; then fail "a copy attached: /efi was mounted"; fi
guest systemctl -q is-failed torngat-esp-check.service || fail "a copy attached: not refused by torngat-esp-check"
echo "ok: a copy of the image attached later: /efi is not mounted"
done_with
qemu_args=()
echo "PASS"
