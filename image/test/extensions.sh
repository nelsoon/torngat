#!/usr/bin/env bash
# Platform extension trust test for the host image: a node merges only extensions signed by a
# certificate of its own image (/usr/lib/verity.d), whatever else the kernel or systemd trusts.
#
#   SSH_KEY=KEY CERT=FILE image/test/extensions.sh IMAGE
#
# The firmware's db holds the vendor keys, ours, and two foreign certificates: B, and an authority V.
# The foreign extensions are ours with the root hash signed again: by B, by a certificate V issued, by
# a certificate put in /etc/verity.d (E) and by one put in /run/verity.d (R).
# 1. First boot, in Setup Mode: our extension merges. The kernel still trusts db: systemd alone takes
#    B's extension (control), torngat-install-extension refuses it. The same for a file with two
#    partition tables, ours for 512-byte sectors (revision 1.1) and B's for 4096-byte ones, which
#    systemd alone reads as B's (control), and refused with revision 1.0 for both (systemd refuses it
#    too); and for B's partitions in the backup GPT behind a primary header with a bad CRC (control).
#    Refused too, though systemd alone reads ours (controls): B's partitions in the backup GPT behind
#    an intact primary, and a hybrid MBR on B's data. And where the kernel reads other partitions
#    than blkid (controls): B's in a primary GPT that blkid refuses (first usable sector 0) and ours
#    in the backup, or one more entry, outside the usable range. For ours the kernel and blkid read
#    the same. MokIgnoreDB is set, with a warning.
#    Configuration extensions and systemd-sysext's socket are masked.
# 2. After enrollment (Secure Boot on) the kernel trusts no firmware certificate. The root is sealed.
#    torngat-install-extension refuses B, V's leaf, E, R (systemd alone takes E and R: controls), ours
#    with a byte of its data changed, with a newline after or a NUL within its signature's JSON, or
#    behind a file system at the start of the file (which systemd-dissect takes instead: control),
#    a file that is not a regular one or is larger than 1 GiB, and installs ours. A restart of
#    systemd-sysext.service (the same check as at boot) refuses V's leaf, R, a directory, a name with
#    a space, a versioned directory, the file with B's partitions where the kernel reads them, and
#    each of the five side files next to ours (as torngat-install-extension does); a reload refuses
#    V's leaf and R and keeps what is merged. The merge ignores a root hash in an extended attribute
#    of ours (systemd-sysext alone takes it: control), and does not use /var/lib/extensions.mutable
#    (systemd-sysext --mutable=auto does: control).
# 3. B's extension put in place by hand and MokIgnoreDB removed: the next boot unlocks the root by
#    itself (PCR 7 unchanged), the kernel trusts db again (control), the boot does not merge B's
#    extension, warns and sets MokIgnoreDB again. Ours installs again.
# 4. Extensions put next to the UKI on the boot partition (B-signed, for the initrd), on a boot where
#    the kernel trusts db: measured (PCR 12, 13: the recovery key is asked for), taken by systemd
#    alone (control), but not merged in the initrd.
# 5. E's extension put in place by hand, its certificate in /etc/verity.d: the next boot unlocks by
#    itself and does not merge it.
# 6. Ours back: it merges at boot, PCR 7 unchanged, no failed units.
# 7. An image with kernel modules of its own (ZFS): MokIgnoreDB is removed, ours passes, B in place
#    is refused.
#    Simulated by hiding the modules directory; a real --zfs image is in zfs-db.sh.
# 8. The version rule of torngat-install-extension, with extensions signed with the image's own key
#    (KEY), built here by sysext/build.sh around the merged torngatd: one with no SYSEXT_VERSION_ID,
#    and one whose version is not a release version (9999.01.0, which a comparison of text would take
#    as newer), are refused, and so is one older than the merged one (ours); a newer one installs,
#    and again (the same version); ours, now older, is refused and the newer one stays merged, the
#    same file. One built for another OS version (VERSION_ID) installs, does not merge, and ours is
#    put back. A second run while another holds the lock is refused and changes nothing; so is a run
#    whose version read fails (mount made to fail): not a refusal of the version, nothing left open.
#    A run cut short after the new file was put in place (simulated: the new file in place, the
#    previous one beside it as .prev): the next run removes .prev when it is the same file, puts it
#    back and merges it when no file is in place, stops naming it when it is not a regular file, and
#    otherwise stops, changing nothing (two different files: before or after the merge, with nothing
#    merged, with a file of the same version label in place, with either file one that can never
#    run). A bad argument is refused before a leftover is looked at.
#    With the newer one installed and not merged, ours is refused (the installed file is the floor);
#    an installed file whose check fails for any reason (its version not a release version, its
#    mount or its mktemp made to fail, a foreign file) refuses ours, nothing changed; once the foreign
#    file is removed, and with nothing installed, ours installs.
# 9. The agent's AppArmor profiles (#144, S1-9b), with extensions built from the tree as in 8: after
#    an install the six are loaded in enforce mode and the agent was restarted (Q221 a), whether it
#    ran or not (on a node not set up its start is skipped, and the restart is still asked for). One
#    without profiles is not installed and ours is put back (Q168 a); so is one whose profiles do not
#    load, after which ours's are loaded again and the agent is restarted under them. With the agent
#    masked and stopped for maintenance in the documented order (Q227 b), a start is refused; an
#    install completes, the agent is not started and the installer says so; once unmasked it starts.
#
#   SSH_KEY=KEY CERT=FILE KEY=FILE image/test/extensions.sh IMAGE
#   KEY: the private key of CERT (a development key: --dev builds make it in their key directory),
#   readable by the user who runs this script.
#
# Run it as a normal user. Needs what secure-boot.sh needs, plus systemd-repart, erofs-utils, gdisk,
# mtools, jq, python3 and strip (binutils); environment: see there. About 15 minutes.
set -euo pipefail
img=${1:?usage: extensions.sh IMAGE}
: "${SSH_KEY:?set SSH_KEY to the private key of the image root user}"
here=$(cd "$(dirname "$0")" && pwd)
cert=$(realpath "${CERT:?set CERT to the certificate the image is signed with}")
key=$(realpath "${KEY:?set KEY to the private key of CERT (case 8)}")
[ -r "$key" ] || { echo "FAIL: $key cannot be read" >&2; exit 1; }
port=${SSH_PORT:-2222}
. "$here/lib.sh"
# apparmor_parser, which sysext/build.sh needs (case 8), is in /usr/sbin.
PATH=$PATH:/usr/sbin:/sbin

ext=/var/lib/extensions/torngat-platform.raw
mok=/sys/firmware/efi/efivars/MokIgnoreDB-605dab50-e046-4300-abb6-3dd810dd8b23
owner=7a3f2c1e-5d0b-4f6a-9c38-1b2e4d6f8a90
refused='not signed by a certificate of this image (/usr/lib/verity.d)'
mkcert() { # NAME [openssl req arguments]
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=extension test $1" \
    -keyout "$work/$1.key" -out "$work/$1.crt" "${@:2}" 2>/dev/null
}
mkcert B
mkcert V -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,digitalSignature
openssl req -newkey rsa:2048 -nodes -subj "/CN=extension test leaf of V" -keyout "$work/Vleaf.key" \
  -out "$work/Vleaf.csr" 2>/dev/null
openssl x509 -req -in "$work/Vleaf.csr" -CA "$work/V.crt" -CAkey "$work/V.key" -CAcreateserial -days 30 \
  -out "$work/Vleaf.crt" 2>/dev/null
mkcert E
mkcert R
# The factory keys without the platform key (Setup Mode), plus B and V in db.
virt-fw-vars -i /usr/share/OVMF/OVMF_VARS_4M.ms.fd -o "$work/setup.fd" -d PK --add-db "$owner" "$work/B.crt" \
  --add-db "$owner" "$work/V.crt" >"$work/vars.log" 2>&1 || { cat "$work/vars.log" >&2; fail "virt-fw-vars"; }
# B-signed extensions for the initrd, as the boot loader passes them on from the boot partition, and
# one (other.sysext) to hide behind ours in a second partition table.
mkdir -p "$work/tree-other/usr/lib/extension-release.d"
echo ID=_any >"$work/tree-other/usr/lib/extension-release.d/extension-release.poly4k"
systemd-repart --make-ddi=sysext --copy-source="$work/tree-other" --empty=create --size=auto --seed=random \
  --private-key="$work/B.key" --certificate="$work/B.crt" --dry-run=no "$work/other.sysext.raw" >"$work/repart.log" 2>&1 ||
  { cat "$work/repart.log" >&2; fail "systemd-repart"; }
for c in sysext confext; do
  t=$work/tree-$c d=$work/tree-$c/usr/lib S=SYSEXT_SCOPE
  [ $c = sysext ] || d=$t/etc S=CONFEXT_SCOPE
  mkdir -p "$d/extension-release.d"
  printf 'ID=_any\n%s=initrd system\n' "$S" >"$d/extension-release.d/extension-release.probe"
  systemd-repart --make-ddi=$c --copy-source="$t" --empty=create --size=auto --seed=random \
    --private-key="$work/B.key" --certificate="$work/B.crt" --dry-run=no "$work/probe.$c.raw" >"$work/repart.log" 2>&1 ||
    { cat "$work/repart.log" >&2; fail "systemd-repart"; }
done

# Start and size (sectors) of our extension's partition of type TYPE.
part() { /usr/sbin/sfdisk -J "$work/ext-ours.raw" | jq -r --arg t "$1" '.partitiontable.partitions[] | select(.type == $t) | "\(.start) \(.size)"'; }
SIG=41092B05-9FC8-4523-994F-2DEF0408B176
DATA=4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709
# Ours with its root hash signed with NAME.key, as systemd-repart signs it.
resign() { # NAME
  jq -j .rootHash "$work/sig.json" >"$work/roothash"
  openssl smime -sign -binary -noattr -md sha256 -outform DER -signer "$work/$1.crt" -inkey "$work/$1.key" \
    -in "$work/roothash" -out "$work/sig.der"
  jq -cj --arg f "$(openssl x509 -in "$work/$1.crt" -outform DER | sha256sum | cut -c1-64)" \
    --arg s "$(base64 -w0 "$work/sig.der")" '.certificateFingerprint = $f | .signature = $s' \
    "$work/sig.json" >"$work/sig.new"
  with_sig "$1" "$work/sig.new"
}
# Ours with FILE, then NULs, as its signature partition.
with_sig() { # NAME FILE
  cp --sparse=always "$work/ext-ours.raw" "$work/ext-$1.raw"
  dd if=/dev/zero of="$work/ext-$1.raw" bs=512 seek="$sig_start" count="$sig_size" conv=notrunc status=none
  dd if="$2" of="$work/ext-$1.raw" bs=512 seek="$sig_start" conv=notrunc status=none
}
copy_in() { for n; do guest "cat >/var/tmp/$n.raw" <"$work/ext-$n.raw"; done; }
merged() { guest "test -x /usr/bin/torngatd && systemd-sysext status --no-pager | grep -q torngat-platform"; }
# Whether systemd alone (kernel, then its own verity.d) takes FILE, extension NAME: the control for
# each refusal.
systemd_takes() { # NAME FILE
  guest "mkdir -p /run/probe && timeout 60 systemd-dissect --image-policy=root=signed+absent:usr=signed+absent \
    --mount $2 /run/probe >/dev/null 2>&1 && test -e /run/probe/usr/lib/extension-release.d/extension-release.$1; r=\$?
    systemd-dissect --umount /run/probe 2>/dev/null; exit \$r"
}
install_refused() { # NAME [MESSAGE]
  if guest "torngat-install-extension /var/tmp/$1.raw" >"$work/out" 2>&1; then fail "$1: installed"; fi
  grep -qF "${2:-$refused}" "$work/out" || { cat "$work/out" >&2; fail "$1: unexpected refusal"; }
  merged || fail "$1: our extension is gone after the refusal"
  echo "ok: torngat-install-extension refuses $1"
}
# The journal from now on: logged MESSAGE finds only lines written after the last mark.
mark() { cursor=$(guest "journalctl -n 1 --show-cursor -o cat" | sed -n 's/^-- cursor: //p'); [ -n "$cursor" ] || fail "no journal cursor"; }
logged() { local out; out=$(guest "journalctl -u systemd-sysext --after-cursor='$cursor' -o cat"); grep -qF -- "$1" <<<"$out"; }
# Puts NAME in place of the installed extension by hand (a new file: the merged one stays intact).
place() { guest "cp /var/tmp/$1.raw $ext.new && mv $ext.new $ext"; }
# The merge as torngat-install-extension and the boot run it refuses what is there, saying MESSAGE.
restart_refused() { # WHAT MESSAGE
  mark
  if guest "systemctl reset-failed systemd-sysext; systemctl restart systemd-sysext" 2>/dev/null; then
    fail "$1: merged"
  fi
  logged "$2" || fail "$1: not refused by check-extensions: $(guest "journalctl -u systemd-sysext --after-cursor='$cursor' -o cat")"
  if merged; then fail "$1: something is merged"; fi
  echo "ok: the merge refuses $1"
}
# Ours installed again, as an operator does after a file put in place by hand: that file removed
# first (an installed file that cannot be checked refuses every install until it is removed).
put_back() { guest "rm -f $ext && torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "ours: not installed"; }; merged || fail "ours: not merged"; }
# The partitions (number, start, size) of /var/tmp/NAME.raw as the kernel makes them on a loop device
# (once udev is done with it: it reads the table again), and as partx (blkid) reads them.
kernel_parts() { guest "l=\$(losetup -f --show -r -P /var/tmp/$1.raw) && udevadm settle && for p in /sys/class/block/\${l##*/}/\${l##*/}p*; do
  [ ! -e \$p ] || echo \$(cat \$p/partition \$p/start \$p/size); done | sort; losetup -d \$l"; }
partx_parts() { guest "partx -g -r -o NR,START,SECTORS /var/tmp/$1.raw | sort"; }
tables='unexpected partition table (not one GPT as systemd-repart writes it)'
platform_keys() { guest "awk '\$8 == \"keyring\" && \$9 == \".platform:\" { print \$10 }' /proc/keys"; }
pcr() { guest cat "/sys/class/tpm/tpm0/pcr-sha256/$1"; }
warned() { local out; out=$(guest "journalctl -b -u systemd-sysext -o cat"); grep -qF -- "$1" <<<"$out"; }

start node "$work/setup.fd"
expect_up "first boot"
merged || fail "our extension is not merged at the first boot"
# The boot's check ran with its temporary files in a root-only directory on the root file system, and
# left nothing there.
[ "$(guest "stat -c '%a %U %F' /var/lib/torngat-check; ls -A /var/lib/torngat-check | wc -l")" = "$(printf '700 root directory\n0')" ] ||
  fail "the check's temporary directory: $(guest "stat -c '%a %U %F' /var/lib/torngat-check; ls -A /var/lib/torngat-check" | xargs)"
echo "ok: the boot's check keeps its temporary files in /var/lib/torngat-check (root only) and leaves none"
guest "test -e $mok" || fail "MokIgnoreDB not set"
warned 'MokIgnoreDB was missing: set' || fail "no warning that MokIgnoreDB was set"
[ "$(platform_keys)" != empty ] || fail "the kernel trusts no db certificate at the first boot: the controls below would prove nothing"
warned 'the kernel trusts the firmware' || fail "no warning that the kernel trusts db"
[ "$(guest 'systemctl is-enabled systemd-confext.service systemd-sysext.socket' | xargs)" = "masked masked" ] ||
  fail "systemd-confext.service, systemd-sysext.socket: $(guest 'systemctl is-enabled systemd-confext.service systemd-sysext.socket' | xargs)"
guest 'systemctl is-active -q systemd-confext.service systemd-sysext.socket' && fail "a masked unit is active"
echo "ok: configuration extensions and the sysext socket are masked"
guest "cat $ext" >"$work/ext-ours.raw"
read -r sig_start sig_size < <(part $SIG)
dd if="$work/ext-ours.raw" bs=512 skip="$sig_start" count="$sig_size" status=none | tr -d '\0' >"$work/sig.json"
for n in B Vleaf E R; do resign "$n"; done
# Still signed, but: a byte of its data changed; its signature's JSON followed by a newline, or with
# a NUL within it.
cp --sparse=always "$work/ext-ours.raw" "$work/ext-data.raw"
read -r start _ < <(part $DATA)
printf x | dd of="$work/ext-data.raw" bs=1 seek=$((start * 512 + 8192)) conv=notrunc status=none
{ cat "$work/sig.json"; echo; } >"$work/sig.new"
with_sig newline "$work/sig.new"
{ head -c 20 "$work/sig.json"; printf '\0'; tail -c +21 "$work/sig.json"; } >"$work/sig.new"
with_sig nul "$work/sig.new"
# Ours behind an erofs file system at the start of the file (the partition table moved past it):
# systemd-dissect takes such a file as that file system, partx as the partitions.
mkdir -p "$work/evil/usr/lib/extension-release.d"
echo ID=_any >"$work/evil/usr/lib/extension-release.d/extension-release.torngat-platform"
mkfs.erofs "$work/evil.erofs" "$work/evil" >/dev/null 2>&1 || fail "mkfs.erofs"
truncate -s $(($(stat -c %s "$work/ext-ours.raw") + (2 << 20))) "$work/ext-poly.raw"
first=2048 i=1
while read -r s n ty u; do
  /usr/sbin/sgdisk -a 8 -j 128 -n $i:$first:+$n -t $i:"$ty" -u $i:"$u" "$work/ext-poly.raw" >/dev/null || fail "sgdisk"
  dd if="$work/ext-ours.raw" of="$work/ext-poly.raw" bs=512 skip="$s" seek="$first" count="$n" conv=notrunc status=none
  first=$((first + n)) i=$((i + 1))
done < <(/usr/sbin/sfdisk -J "$work/ext-ours.raw" | jq -r '.partitiontable.partitions[] | "\(.start) \(.size) \(.type) \(.uuid)"')
dd if="$work/evil.erofs" of="$work/ext-poly.raw" bs=1024 skip=1 seek=1 conv=notrunc status=none
# Ours under a 512-byte-sector table of revision 1.1 (blkid and partx take it), B's under a
# 4096-byte-sector one (systemd takes it); and the same with revision 1.0 for both (systemd refuses).
python3 -I "$here/gpt-two-tables.py" "$work/ext-ours.raw" "$work/other.sysext.raw" "$work/ext-poly4k.raw" ||
  fail "gpt-two-tables.py"
python3 -I "$here/gpt-two-tables.py" "$work/ext-ours.raw" "$work/other.sysext.raw" "$work/ext-poly4k10.raw" --rev10 ||
  fail "gpt-two-tables.py"
# Ours under a primary GPT and B's in the backup GPT; the same with a bad primary header CRC (every
# reader takes the backup); ours with a hybrid MBR whose second partition is B's data; B's in a
# primary GPT that only the kernel takes (first usable sector 0) and ours in the backup, which blkid
# takes; ours in both, with an entry before them outside the usable range, which only the kernel takes.
for m in backup badcrc hybrid fu0 outside; do
  python3 -I "$here/gpt-two-tables.py" "$work/ext-ours.raw" "$work/other.sysext.raw" "$work/ext-$m.raw" --$m ||
    fail "gpt-two-tables.py"
done
copy_in ours B poly4k poly4k10 backup badcrc hybrid fu0 outside
[ "$(kernel_parts ours)" = "$(partx_parts ours)" ] || fail "the kernel and partx read other partitions in ours"
echo "ok: the kernel and partx read the same partitions in ours"
systemd_takes torngat-platform /var/tmp/B.raw || fail "control: systemd does not take B's extension while the kernel trusts db"
install_refused B
systemd_takes poly4k /var/tmp/poly4k.raw || fail "control: systemd does not take B's table in poly4k.raw"
install_refused poly4k 'not a GPT image, or not only one'
if guest "systemd-dissect --json=short /var/tmp/poly4k10.raw" >/dev/null 2>&1; then
  fail "control: systemd takes poly4k10.raw (two tables)"
fi
install_refused poly4k10 'not a GPT image, or not only one'
systemd_takes poly4k /var/tmp/badcrc.raw || fail "control: systemd does not take B's backup table in badcrc.raw"
install_refused badcrc "$tables"
# Two tables that differ, or a hybrid MBR: refused even where systemd reads ours (controls).
for m in backup hybrid; do
  systemd_takes torngat-platform /var/tmp/$m.raw || fail "control: systemd does not take ours in $m.raw"
  install_refused $m "$tables"
done
# The kernel makes other partitions than blkid finds (controls): B's, or one more.
[ "$(kernel_parts fu0)" != "$(partx_parts fu0)" ] || fail "control: the kernel and partx read the same partitions in fu0.raw"
install_refused fu0 "$tables"
[ "$(kernel_parts outside)" != "$(partx_parts outside)" ] || fail "control: the kernel and partx read the same partitions in outside.raw"
install_refused outside "$tables"
guest torngat-enroll-secure-boot >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "enrollment"; }
shut_down
echo "ok: first boot"

REUSE=1 start node "$work/setup.fd"
expect_up "after enrollment"
expect_enforced
[ "$(platform_keys)" = empty ] || fail "the kernel still trusts db certificates: $(platform_keys)"
guest "test -e /var/lib/torngat-seal/sealable" || fail "not sealable"
recovery=$(guest torngat-seal-root 2>"$work/seal.err") || { cat "$work/seal.err" >&2; fail "sealing"; }
recovery=$(grep -oE '[a-z]{8}(-[a-z]{8}){7}' <<<"$recovery") || fail "no recovery key shown"
[ "$(slots)" = "recovery tpm2" ] || fail "slots after sealing: $(slots)"
pcr7=$(pcr 7)
copy_in ours B Vleaf E R data newline nul poly fu0
guest "mkdir -p /etc/verity.d /run/verity.d" && guest "cat >/etc/verity.d/E.crt" <"$work/E.crt" &&
  guest "cat >/run/verity.d/R.crt" <"$work/R.crt"
if systemd_takes torngat-platform /var/tmp/B.raw; then fail "the kernel still takes B's extension"; fi
systemd_takes torngat-platform /var/tmp/E.raw || fail "control: systemd does not take E's extension (/etc/verity.d)"
systemd_takes torngat-platform /var/tmp/R.raw || fail "control: systemd does not take R's extension (/run/verity.d)"
for n in B Vleaf E R; do install_refused "$n"; done
install_refused data 'does not match its signed root hash'
install_refused newline 'unexpected signature partition'
install_refused nul 'unexpected signature partition'
grep -q '"partno":null' <<<"$(guest "systemd-dissect --json=short /var/tmp/poly.raw")" ||
  fail "control: systemd-dissect does not take poly.raw as a file system"
install_refused poly 'not a GPT image, or not only one'
# Not a regular file (cp would read it without end), or larger than any extension.
guest "ln -sf /dev/zero /var/tmp/zero.raw && truncate -s 1025M /var/tmp/big.raw"
install_refused zero 'is not a regular file'
install_refused big 'larger than 1 GiB'
guest "rm /var/tmp/zero.raw /var/tmp/big.raw"
put_back
echo "ok: torngat-install-extension installs ours"
for n in Vleaf R; do
  place $n
  mark
  status=$(guest "systemd-sysext status --no-pager")
  if guest "systemctl reload systemd-sysext" 2>/dev/null; then fail "$n: reload merged"; fi
  logged "$refused" || fail "$n: reload not refused by check-extensions"
  [ "$(guest "systemd-sysext status --no-pager")" = "$status" ] || fail "$n: reload changed what is merged"
  echo "ok: a reload refuses $n and keeps what is merged"
  restart_refused "$n" "$refused"
  put_back
done
guest "mkdir -p /run/extensions/probe/usr/lib/extension-release.d && echo ID=_any \
  >/run/extensions/probe/usr/lib/extension-release.d/extension-release.probe"
restart_refused "a directory" 'probe: not an image file named after it (directory'
guest "rm -r /run/extensions/probe /run/verity.d/R.crt"
put_back
guest "mkdir -p /run/extensions && cp /var/tmp/ours.raw '/run/extensions/a b.raw'"
if grep -q '^a b ' <<<"$(guest "systemd-sysext list --no-legend")"; then
  restart_refused "a name with a space" 'a: not an image file named after it'
else
  fail "a name with a space: not listed by systemd-sysext (the case is not tested)"
fi
guest "rm '/run/extensions/a b.raw'"
put_back
guest "mkdir -p /run/extensions/torngat-platform.raw.v &&
  cp /var/tmp/ours.raw /run/extensions/torngat-platform.raw.v/torngat-platform_9.raw"
restart_refused "a versioned directory" 'torngat-platform: not an image file named after it'
guest "rm -r /run/extensions/torngat-platform.raw.v"
put_back
# B's partitions where the kernel reads them, ours where blkid does.
place fu0
restart_refused fu0 "$tables"
put_back
# Each file next to ours that systemd-sysext alone takes a root hash, its signature or a hash tree
# from: refused at the merge and by torngat-install-extension.
for s in roothash roothash.p7s usrhash usrhash.p7s verity; do
  guest ": >/var/lib/extensions/torngat-platform.$s"
  restart_refused "a side file (.$s)" "torngat-platform.$s next to it"
  if guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1; then fail ".$s: installed"; fi
  grep -qF "torngat-platform.$s next to the extension: remove it first" "$work/out" || { cat "$work/out" >&2; fail ".$s: unexpected refusal"; }
  echo "ok: torngat-install-extension refuses a side file (.$s)"
  guest "rm /var/lib/extensions/torngat-platform.$s"
  put_back
done
# A root hash in an extended attribute of ours (user.verity.roothash, set by extracting a tar file):
# systemd-sysext alone takes it (control: the merge fails), the unit ignores it.
python3 -I - "$work/ext-ours.raw" "$work/xattr.tar" <<'EOF'
import sys, tarfile
t = tarfile.open(sys.argv[2], 'w', format=tarfile.PAX_FORMAT)
i = t.gettarinfo(sys.argv[1], arcname='torngat-platform.raw')
i.pax_headers = {'SCHILY.xattr.user.verity.roothash': '0' * 64}
t.addfile(i, open(sys.argv[1], 'rb'))
t.close()
EOF
guest "cat >/var/tmp/xattr.tar" <"$work/xattr.tar"
guest "mkdir /var/tmp/x && tar --xattrs --xattrs-include='user.*' -xf /var/tmp/xattr.tar -C /var/tmp/x &&
  cp --preserve=xattr /var/tmp/x/torngat-platform.raw $ext.new && mv $ext.new $ext && rm -r /var/tmp/x /var/tmp/xattr.tar"
if guest "systemd-sysext refresh --image-policy=root=signed+absent:usr=signed+absent" >"$work/out" 2>&1; then
  fail "control: systemd-sysext does not take user.verity.roothash"
fi
guest "systemctl reset-failed systemd-sysext; systemctl restart systemd-sysext" >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "xattr: the merge failed"; }
merged || fail "xattr: ours is not merged"
echo "ok: the merge ignores user.verity.roothash"
put_back
# A writable layer over /usr: systemd-sysext uses it only when asked to (control).
guest "mkdir -p /var/lib/extensions.mutable/usr/lib && : >/var/lib/extensions.mutable/usr/lib/mutable-probe"
guest "systemd-sysext refresh --mutable=auto --image-policy=root=signed+absent:usr=signed+absent && test -e /usr/lib/mutable-probe" \
  >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "control: systemd-sysext --mutable=auto does not use /var/lib/extensions.mutable"; }
guest "systemctl reset-failed systemd-sysext; systemctl restart systemd-sysext" || fail "mutable: the merge failed"
if guest "test -e /usr/lib/mutable-probe"; then fail "mutable: /var/lib/extensions.mutable used by the merge"; fi
merged || fail "mutable: ours is not merged"
guest "rm -r /var/lib/extensions.mutable"
echo "ok: the merge does not use /var/lib/extensions.mutable"
place B
guest "chattr -i $mok && rm $mok"
shut_down

REUSE=1 start node "$work/setup.fd"
expect_up "MokIgnoreDB removed (sealed root)"
[ "$(pcr 7)" = "$pcr7" ] || fail "PCR 7 changed"
[ "$(platform_keys)" != empty ] || fail "the kernel trusts no db certificate without MokIgnoreDB"
systemd_takes torngat-platform /var/tmp/B.raw || fail "control: systemd does not take B's extension without MokIgnoreDB"
if merged; then fail "B's extension merged at boot"; fi
warned "/var/lib/extensions/torngat-platform.raw: $refused" || fail "B at boot: not refused by check-extensions"
warned 'MokIgnoreDB was missing: set' || fail "MokIgnoreDB: no warning"
warned 'the kernel trusts the firmware' || fail "keyring: no warning"
guest "test -e $mok" || fail "MokIgnoreDB not set again"
put_back
guest "chattr -i $mok && rm $mok"
shut_down
echo "ok: without MokIgnoreDB, unlocks by itself, B not merged at boot, MokIgnoreDB set again"

# The directory next to the UKI where the boot loader looks for extensions.
esp=$(/usr/sbin/sfdisk -J "$work/node/disk.raw" | jq '.partitiontable.partitions[0].start * 512')
xd=$(mdir -b -i "$work/node/disk.raw@@$esp" ::/EFI/Linux | grep -m1 '\.efi$').extra.d
mmd -i "$work/node/disk.raw@@$esp" "$xd"
for c in sysext confext; do mcopy -i "$work/node/disk.raw@@$esp" "$work/probe.$c.raw" "$xd/probe.$c.raw"; done
REUSE=1 start node "$work/setup.fd"
expect_locked "extensions on the boot partition"
printf %s "$recovery" | type_line
expect_up "recovery key, extensions on the boot partition"
[ "$(platform_keys)" != empty ] || fail "boot partition: the kernel trusts no db certificate"
for n in 12 13; do [ "$(pcr $n | tr -d 0)" != "" ] || fail "PCR $n: the boot loader did not pass the extensions on"; done
guest "cat >/var/tmp/probe.sysext.raw" <"$work/probe.sysext.raw"
systemd_takes probe /var/tmp/probe.sysext.raw || fail "control: systemd does not take the B-signed sysext"
guest 'journalctl -b -o cat' >"$work/journal"
merged || fail "boot partition: ours is not merged"
[ "$(grep -c "Merged extensions into '/usr'" "$work/journal")" = 1 ] || fail "boot partition: merged in the initrd"
if grep -q "Merged extensions into '/etc'\|/\.extra/" "$work/journal"; then fail "boot partition: confext merged or looked at"; fi
shut_down
mdeltree -i "$work/node/disk.raw@@$esp" "$xd"
echo "ok: extensions on the boot partition are measured but not merged in the initrd"
REUSE=1 start node "$work/setup.fd"
expect_up "boot partition clean again"
place E
shut_down

REUSE=1 start node "$work/setup.fd"
expect_up "E installed by hand"
[ "$(platform_keys)" = empty ] || fail "the kernel trusts db certificates again"
if merged; then fail "E's extension merged at boot"; fi
warned "/var/lib/extensions/torngat-platform.raw: $refused" || fail "E at boot: not refused by check-extensions"
put_back
guest "rm /etc/verity.d/E.crt"
shut_down
echo "ok: E (/etc/verity.d) not merged at boot"

REUSE=1 start node "$work/setup.fd"
expect_up "ours back"
merged || fail "our extension is not merged at boot"
[ "$(pcr 7)" = "$pcr7" ] || fail "PCR 7 changed"
if warned 'check-extensions'; then fail "unexpected warnings: $(guest 'journalctl -b -u systemd-sysext -o cat')"; fi
no_failed_units
echo "ok: ours merges at boot"
# An image with kernel modules of its own (ZFS, signed with the image key, which the kernel finds only
# in db): MokIgnoreDB is removed, and B in place is refused. Shown by hiding the modules directory.
k=$(guest uname -r)
guest "mount -t tmpfs tmpfs /usr/lib/modules/$k && mkdir /usr/lib/modules/$k/updates &&
  : >/usr/lib/modules/$k/updates/zfs.ko"
guest /usr/lib/torngat/check-extensions >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "own modules: ours refused"; }
grep -qF 'MokIgnoreDB removed' "$work/out" || { cat "$work/out" >&2; fail "own modules: MokIgnoreDB not removed"; }
if guest "test -e $mok"; then fail "own modules: MokIgnoreDB still there"; fi
place B
if guest /usr/lib/torngat/check-extensions >"$work/out" 2>&1; then fail "own modules: B accepted"; fi
guest "umount /usr/lib/modules/$k"
grep -qF "/var/lib/extensions/torngat-platform.raw: $refused" "$work/out" || { cat "$work/out" >&2; fail "own modules: B not refused"; }
put_back
guest "test -e $mok" || fail "MokIgnoreDB not set again"
echo "ok: an image with its own kernel modules keeps db, ours passes, B is refused"

# 8. The version rule. The merged version, from the merged extension (it is ours here).
merged_version() { guest "sed -n 's/^SYSEXT_VERSION_ID=//p' /usr/lib/extension-release.d/extension-release.torngat-platform"; }
ours_v=$(merged_version)
[[ $ours_v =~ ^([0-9]{4})\.[1-9][0-9]*\.[0-9]+$ ]] && ((10#${BASH_REMATCH[1]} > 0 && 10#${BASH_REMATCH[1]} < 9999)) ||
  fail "ours: version '$ours_v' (a release version with a year from 0001 to 9998 is needed here)"
y=$((10#${BASH_REMATCH[1]}))
older_v=$(printf %04d.1.0 $((y - 1))) newer_v=$(printf %04d.1.0 $((y + 1)))
guest "cat /usr/bin/torngatd" >"$work/torngatd"
guest "cat /usr/bin/torngat-formulas" >"$work/formulas"
mkext() { # NAME VERSION: an extension signed with KEY, as sysext/build.sh makes it
  "$here/../sysext/build.sh" --torngatd "$work/torngatd" --formulas "$work/formulas" --version "$2" \
    --key "$key" --cert "$cert" --out "$work/v" >"$work/build.log" 2>&1 || { cat "$work/build.log" >&2; fail "sysext/build.sh --version $2"; }
  mv "$work/v/torngat-platform_$2.raw" "$work/ext-$1.raw"
}
mkext older "$older_v"
mkext newer "$newer_v"
mkext notrelease 9999.01.0
# The same tree with another extension-release (sysext/build.sh writes only its own), signed with KEY;
# CMD, when given, changes the tree first (run in it).
mkrel() { # NAME RELEASE-FILE-TEXT [CMD]
  mkdir -p "$work/tree-$1/usr/lib/extension-release.d"
  cp -a "$here/../sysext/tree/." "$work/tree-$1/"
  install -D -m 0755 "$work/torngatd" "$work/tree-$1/usr/bin/torngatd"
  printf %s "$2" >"$work/tree-$1/usr/lib/extension-release.d/extension-release.torngat-platform"
  [ -z "${3:-}" ] || (cd "$work/tree-$1" && eval "$3") || fail "$1: the tree could not be changed"
  systemd-repart --make-ddi=sysext --copy-source="$work/tree-$1" --empty=create --size=auto --seed=random \
    --private-key="$key" --certificate="$cert" --dry-run=no "$work/ext-$1.raw" >"$work/repart.log" 2>&1 ||
    { cat "$work/repart.log" >&2; fail "systemd-repart ($1)"; }
}
mkrel nover $'ID=debian\nVERSION_ID=13\nARCHITECTURE=x86-64\nSYSEXT_SCOPE=system\nSYSEXT_ID=torngat-platform\n'
mkrel otheros $'ID=debian\nVERSION_ID=12\nARCHITECTURE=x86-64\nSYSEXT_SCOPE=system\nSYSEXT_ID=torngat-platform\nSYSEXT_VERSION_ID='"$ours_v"$'\n'
copy_in older newer notrelease nover otheros
version_refused() { # NAME MESSAGE: refused for its version, ours stays merged at its version
  install_refused "$1" "$2"
  grep -qF 'its version is refused' "$work/out" || { cat "$work/out" >&2; fail "$1: not refused for its version"; }
  [ "$(merged_version)" = "$ours_v" ] || fail "$1: the merged version is $(merged_version), not $ours_v"
}
unreadable='its version cannot be read (one line SYSEXT_VERSION_ID=year.release.revision'
version_refused nover "$unreadable"
version_refused notrelease "$unreadable"
version_refused older "version $older_v is older than the merged platform extension's, $ours_v"
# Another OS version: past the checks, not merged by systemd-sysext, ours put back.
sum=$(guest "sha256sum <$ext")
if guest "torngat-install-extension /var/tmp/otheros.raw" >"$work/out" 2>&1; then cat "$work/out" >&2; fail "otheros: installed"; fi
grep -qF 'does not merge or its AppArmor profiles do not load or it has none; putting the previous extension back' "$work/out" || { cat "$work/out" >&2; fail "otheros: unexpected outcome"; }
merged && [ "$(merged_version)" = "$ours_v" ] && [ "$(guest "sha256sum <$ext")" = "$sum" ] ||
  fail "otheros: ours is not back in place and merged"
echo "ok: torngat-install-extension installs one for another OS version, it does not merge, ours is put back"
# A second run while another holds the lock: refused, nothing changed.
lock=/var/lib/extensions/.torngat-install-extension.lock
guest "nohup flock $lock sleep 30 >/dev/null 2>&1 </dev/null &"
guest "for i in \$(seq 50); do flock -n $lock true || exit 0; sleep 0.1; done; exit 1" || fail "lock: not held by the test"
if guest "torngat-install-extension /var/tmp/newer.raw" >"$work/out" 2>&1; then fail "lock: installed while another run held the lock"; fi
grep -qF 'another torngat-install-extension is running: nothing was changed' "$work/out" || { cat "$work/out" >&2; fail "lock: unexpected refusal"; }
merged && [ "$(merged_version)" = "$ours_v" ] && [ "$(guest "sha256sum <$ext")" = "$sum" ] &&
  guest "! test -e /var/lib/extensions/torngat-platform.incoming" || fail "lock: something changed"
guest "flock $lock true" # until the holder has ended
echo "ok: torngat-install-extension refuses a second run while one holds the lock, and nothing changes"
# The version read fails (mount made to fail): not a version refusal, nothing changed, nothing left open.
guest "mkdir -p /run/fakebin && printf '#!/bin/sh\nexit 32\n' >/run/fakebin/mount && chmod 755 /run/fakebin/mount"
if guest "PATH=/run/fakebin:\$PATH torngat-install-extension /var/tmp/newer.raw" >"$work/out" 2>&1; then fail "mount: installed"; fi
guest "rm -r /run/fakebin"
grep -qF 'cannot mount its data (or the file changed since it was checked): its version cannot be read, nothing was changed' "$work/out" &&
  grep -qF 'the check could not be done (above); nothing was changed' "$work/out" &&
  ! grep -qF 'its version is refused' "$work/out" || { cat "$work/out" >&2; fail "mount: unexpected outcome"; }
merged && [ "$(merged_version)" = "$ours_v" ] && [ "$(guest "sha256sum <$ext")" = "$sum" ] || fail "mount: something changed"
[ "$(guest "dmsetup ls | grep -c torngat-check; losetup -a | grep -c torngat-platform.incoming" | xargs)" = "0 0" ] ||
  fail "mount: a device-mapper or loop device was left: $(guest "dmsetup ls; losetup -a" | xargs)"
if grep -qF 'cannot release' "$work/out"; then cat "$work/out" >&2; fail "mount: a release warning"; fi
echo "ok: torngat-install-extension says a failed version read is not a version refusal, changes nothing, leaves nothing open"
# A run cut short with two different files: the next run (here one that would be refused anyway)
# stops before anything else and changes nothing; the operator chooses. NAME.
two_valid_leftover() {
  local before
  before=$(guest "sha256sum <$ext; sha256sum <$prevf; systemd-sysext status --no-pager")
  if guest "torngat-install-extension /var/tmp/older.raw" >"$work/out" 2>&1; then fail "$1: older installed"; fi
  grep -qF "$prevf $stop" "$work/out" && ! grep -qF 'is older than' "$work/out" || { cat "$work/out" >&2; fail "$1: unexpected outcome"; }
  [ "$(guest "sha256sum <$ext; sha256sum <$prevf; systemd-sysext status --no-pager")" = "$before" ] || fail "$1: something changed"
}
stop="was left by an install cut short, beside another $ext: nothing was changed"
# Cut short after the new file (newer) was put in place, before the merge: ours (as .prev) runs.
prevf=/var/lib/extensions/torngat-platform.prev
guest "cp /var/tmp/newer.raw $ext.new && ln $ext $prevf && mv $ext.new $ext"
two_valid_leftover "before the merge"
guest "mv -f $prevf $ext" # the operator's choice: ours
merged && [ "$(merged_version)" = "$ours_v" ] && [ "$(guest "sha256sum <$ext")" = "$sum" ] || fail "before the merge: ours is not in place"
echo "ok: after an install cut short before the merge, with two valid files, the next run stops and changes nothing"
# The same with a file of the same version label in place (built for another OS version): the label
# decides nothing.
guest "cp /var/tmp/otheros.raw $ext.new && ln $ext $prevf && mv $ext.new $ext"
two_valid_leftover "same label"
guest "mv -f $prevf $ext"
merged && [ "$(merged_version)" = "$ours_v" ] && [ "$(guest "sha256sum <$ext")" = "$sum" ] || fail "same label: ours is not in place"
echo "ok: after an install cut short with a file of the same version label in place, the next run stops and changes nothing"
for n in "a newer version" "the same version again"; do
  guest "torngat-install-extension /var/tmp/newer.raw" >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "newer: not installed ($n)"; }
  grep -qF "installed /var/tmp/newer.raw (version $newer_v)" "$work/out" || { cat "$work/out" >&2; fail "newer: no version said"; }
  merged || fail "newer: not merged ($n)"
  [ "$(merged_version)" = "$newer_v" ] || fail "newer: the merged version is $(merged_version) ($n)"
  echo "ok: torngat-install-extension installs $n ($newer_v)"
done
sum=$(guest "sha256sum <$ext")
if guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1; then fail "ours: installed over a newer one"; fi
grep -qF "version $ours_v is older than the merged platform extension's, $newer_v" "$work/out" &&
  grep -qF 'its version is refused' "$work/out" || { cat "$work/out" >&2; fail "ours: unexpected refusal"; }
merged && [ "$(merged_version)" = "$newer_v" ] && [ "$(guest "sha256sum <$ext")" = "$sum" ] ||
  fail "ours: the newer extension did not stay merged and in place"
echo "ok: torngat-install-extension refuses an older one (ours) and the newer one stays merged"
# Cut short after the newer one was merged, before .prev was removed: two valid files again.
guest "cp /var/tmp/ours.raw $prevf"
two_valid_leftover "after the merge"
guest "rm $prevf" # the operator's choice: the newer one, which runs
merged && [ "$(merged_version)" = "$newer_v" ] && [ "$(guest "sha256sum <$ext")" = "$sum" ] || fail "after the merge: the newer one is not in place"
echo "ok: after an install cut short once it had merged, with two valid files, the next run stops and changes nothing"
# Installed and not merged (as after a merge refused at boot): the installed file is the floor.
guest "systemd-sysext unmerge" >/dev/null 2>&1 || fail "unmerge failed"
if merged; then fail "still merged after unmerge"; fi
if guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1; then fail "ours: installed over an installed newer one"; fi
grep -qF "version $ours_v is older than the installed platform extension's (not merged), $newer_v" "$work/out" ||
  { cat "$work/out" >&2; fail "ours over the installed newer one: unexpected refusal"; }
[ "$(guest "sha256sum <$ext")" = "$sum" ] || fail "ours over the installed newer one: the installed file changed"
echo "ok: with nothing merged, torngat-install-extension refuses one older than the installed file"
# An installed file whose check fails, for whatever reason, refuses every install until it is
# removed. First: its version is not a release version.
unchecked="the installed platform extension ($ext, not merged) could not be checked, so the new one cannot be compared with it"
place notrelease
nsum=$(guest "sha256sum <$ext")
if guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1; then fail "notrelease installed: ours installed"; fi
grep -qF "$unchecked" "$work/out" && grep -qF "remove it first: rm $ext" "$work/out" &&
  grep -qF 'its version is refused' "$work/out" || { cat "$work/out" >&2; fail "notrelease installed: unexpected refusal"; }
[ "$(guest "sha256sum <$ext")" = "$nsum" ] || fail "notrelease installed: the installed file changed"
echo "ok: with nothing merged, torngat-install-extension refuses while the installed file's version cannot be read"
# The check of the installed file not done (its mount, the second one of the run, made to fail).
place newer
guest "mkdir -p /run/fakebin && printf '#!/bin/sh\n[ ! -e /run/fakebin/once ] || exit 32\n: >/run/fakebin/once\nexec /usr/bin/mount \"\$@\"\n' >/run/fakebin/mount && chmod 755 /run/fakebin/mount"
if guest "PATH=/run/fakebin:\$PATH torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1; then fail "floor not read: ours installed"; fi
guest "rm -r /run/fakebin"
grep -qF "$unchecked" "$work/out" && grep -qF 'cannot mount its data' "$work/out" &&
  grep -qF 'its version is refused' "$work/out" || { cat "$work/out" >&2; fail "floor not read: unexpected outcome"; }
[ "$(guest "sha256sum <$ext")" = "$sum" ] || fail "floor not read: the installed file changed"
[ "$(guest "dmsetup ls | grep -c torngat-check; losetup -a | grep -v deleted | grep -c 'torngat-platform\\.raw'" | xargs)" = "0 0" ] ||
  fail "floor not read: a device-mapper or loop device was left: $(guest "dmsetup ls; losetup -a" | xargs)"
echo "ok: with nothing merged, torngat-install-extension refuses when the installed file's check cannot be done"
# The same when the check of the installed file stops for another reason (its mktemp, the second of
# the run, made to fail).
guest "mkdir -p /run/fakebin && printf '#!/bin/sh\n[ ! -e /run/fakebin/once ] || exit 1\n: >/run/fakebin/once\nexec /usr/bin/mktemp \"\$@\"\n' >/run/fakebin/mktemp && chmod 755 /run/fakebin/mktemp"
if guest "PATH=/run/fakebin:\$PATH torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1; then fail "floor check stopped: ours installed"; fi
guest "rm -r /run/fakebin"
grep -qF "$unchecked" "$work/out" && grep -qF 'no temporary directory in /var/lib/torngat-check' "$work/out" &&
  grep -qF 'its version is refused' "$work/out" || { cat "$work/out" >&2; fail "floor check stopped: unexpected outcome"; }
[ "$(guest "sha256sum <$ext")" = "$sum" ] || fail "floor check stopped: the installed file changed"
echo "ok: with nothing merged, torngat-install-extension refuses when the installed file's check stops for another reason"
# A foreign file installed (not an extension signed for this image): refused the same way; once it
# is removed, ours installs.
place B
bsum=$(guest "sha256sum <$ext")
if guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1; then fail "B installed: ours installed"; fi
grep -qF "$unchecked" "$work/out" && grep -qF 'not signed by a certificate of this image' "$work/out" ||
  { cat "$work/out" >&2; fail "B installed: unexpected refusal"; }
[ "$(guest "sha256sum <$ext")" = "$bsum" ] || fail "B installed: the installed file changed"
guest "rm $ext"
put_back
[ "$(merged_version)" = "$ours_v" ] || fail "ours: the merged version is $(merged_version) after B was removed"
echo "ok: with a foreign file installed, torngat-install-extension refuses until it is removed, then installs ours"
# Nothing installed: nothing to compare with.
guest "rm $ext && systemctl reset-failed systemd-sysext; systemctl restart systemd-sysext" || fail "unmerging failed"
if merged; then fail "still merged without the file"; fi
put_back
[ "$(merged_version)" = "$ours_v" ] || fail "ours: the merged version is $(merged_version) after a first install"
echo "ok: with nothing installed, torngat-install-extension installs ours (nothing to compare with)"
# Leftovers with nothing merged. .prev the same file as the one in place (cut between the link and
# the move): it goes and the run installs.
osum=$(guest "sha256sum <$ext")
guest "systemd-sysext unmerge >/dev/null 2>&1 && ln $ext $prevf" || fail "same file leftover: setup"
guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "same file leftover: not installed"; }
grep -qF "$prevf was left by an install cut short (the same as $ext): removed" "$work/out" ||
  { cat "$work/out" >&2; fail "same file leftover: unexpected outcome"; }
merged && [ "$(merged_version)" = "$ours_v" ] && guest "! test -e $prevf" || fail "same file leftover: ours not merged, or .prev left"
echo "ok: after an install cut short between the link and the move, the next run removes .prev and installs"
# Both valid, nothing merged: stop, nothing changed.
guest "systemd-sysext unmerge >/dev/null 2>&1 && cp /var/tmp/newer.raw $prevf" || fail "nothing merged leftover: setup"
if guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1; then fail "nothing merged leftover: installed"; fi
grep -qF "$prevf $stop" "$work/out" || { cat "$work/out" >&2; fail "nothing merged leftover: unexpected outcome"; }
[ "$(guest "sha256sum <$ext")" = "$osum" ] && guest "test -e $prevf" || fail "nothing merged leftover: something changed"
guest "rm $prevf"
echo "ok: after an install cut short with nothing merged and two valid files, the next run stops and changes nothing"
# A file in place that can never run (B), ours as .prev, nothing merged: no check decides, the run
# stops and changes nothing.
place B
guest "cp /var/tmp/ours.raw $prevf"
two_valid_leftover "B in place"
guest "mv -f $prevf $ext && systemctl reset-failed systemd-sysext; systemctl restart systemd-sysext" # the operator's choice
merged && [ "$(merged_version)" = "$ours_v" ] && [ "$(guest "sha256sum <$ext")" = "$osum" ] || fail "B in place: ours not back"
echo "ok: after an install cut short with a file in place that can never run, the next run stops and changes nothing"
# .prev that can never run (B) beside ours: the same.
guest "cp /var/tmp/B.raw $prevf"
two_valid_leftover "B as .prev"
guest "rm $prevf"
echo "ok: after an install cut short with a .prev that can never run, the next run stops and changes nothing"
# No file in place (cut after .prev was made and the file in place removed by hand, say): .prev is
# put back and merged, and the run goes on.
guest "mv $ext $prevf && systemctl reset-failed systemd-sysext; systemctl restart systemd-sysext"
if merged; then fail "no file in place: still merged"; fi
guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "no file in place: not installed"; }
grep -qF "$prevf was left by an install cut short (no file in place): putting it back as $ext and merging it again" "$work/out" ||
  { cat "$work/out" >&2; fail "no file in place: unexpected outcome"; }
merged && [ "$(merged_version)" = "$ours_v" ] && [ "$(guest "sha256sum <$ext")" = "$osum" ] && guest "! test -e $prevf" ||
  fail "no file in place: ours not in place and merged, or .prev left"
echo "ok: after an install cut short with no file in place, the next run puts .prev back and merges it"
# A .prev that is not a regular file (a dangling link): named, nothing changed.
guest "ln -s /nonexistent $prevf"
if guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1; then fail "dangling .prev: installed"; fi
grep -qF "$prevf is not a regular file (a leftover, or put there by hand): nothing was changed" "$work/out" ||
  { cat "$work/out" >&2; fail "dangling .prev: unexpected outcome"; }
merged && [ "$(guest "sha256sum <$ext")" = "$osum" ] && guest "test -L $prevf" || fail "dangling .prev: something changed"
guest "rm $prevf"
echo "ok: a .prev that is not a regular file stops the next run, named, and nothing changes"
# A bad argument changes nothing, even with a leftover there.
guest "cp /var/tmp/newer.raw $prevf"
if guest "torngat-install-extension /var/tmp/missing.raw" >"$work/out" 2>&1; then fail "bad argument: succeeded"; fi
grep -qF '/var/tmp/missing.raw is not a regular file' "$work/out" && ! grep -qF 'install cut short' "$work/out" ||
  { cat "$work/out" >&2; fail "bad argument: unexpected outcome"; }
guest "test -e $prevf && rm $prevf"
echo "ok: a bad argument is refused before a leftover is looked at"

# 9. The agent's AppArmor profiles. Ours is merged here, at its version. When the system manager last
# tried to start the agent (each start, whether its conditions hold or not).
agent_tried() { guest "systemctl show -P ConditionTimestampMonotonic torngatd.service"; }
under_profiles "ours, installed"
# Ours's tree, with ours's extension-release, changed.
release=$(guest "cat /usr/lib/extension-release.d/extension-release.torngat-platform")$'\n'
mkrel noprofiles "$release" 'rm -r usr/lib/torngat/apparmor.d'
mkrel badprofiles "$release" 'printf "not a rule\n" >>usr/lib/torngat/apparmor.d/rules/nft'
copy_in noprofiles badprofiles
# Installed again: the agent is restarted (Q221 a), under the profiles.
before=$(agent_tried)
guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "ours again: not installed"; }
[ "$(agent_tried)" != "$before" ] || fail "ours again: the agent was not restarted"
under_profiles "ours, installed again"
echo "ok: an install restarts the agent, the six profiles in enforce mode"
# Masked and stopped for maintenance, in the documented order (Q227 b, docs/admin/nodes.md): a start
# is refused until the unmask; an install completes, says so and does not try to start the agent.
masked_fail() { guest "systemctl unmask --runtime torngatd"; cat "$work/out" >&2; fail "masked: $1"; }
guest "systemctl mask --runtime torngatd && systemctl stop torngatd torngat-controller" >"$work/out" 2>&1 ||
  masked_fail "the mask and stop failed"
[ "$(guest 'systemctl is-active torngatd' 2>/dev/null)" = inactive ] || masked_fail "the agent still runs"
guest "systemctl start torngatd" >"$work/out" 2>&1 && masked_fail "a start was not refused"
grep -qF 'Unit torngatd.service is masked' "$work/out" || masked_fail "a start was refused, but not for the mask"
echo "ok: masked and stopped in the documented order, a start of the agent is refused"
guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1 || masked_fail "not installed"
# A restart tried on a masked unit fails with systemd's "Unit torngatd.service is masked" (and leaves
# no trace in the unit's timestamps): its absence is what shows the installer did not try.
grep -qF 'torngatd is masked for maintenance: not restarted' "$work/out" && ! grep -qF 'is masked.' "$work/out" ||
  masked_fail "unexpected outcome"
[ "$(guest 'systemctl is-active torngatd' 2>/dev/null)" = inactive ] || masked_fail "the agent runs"
before=$(agent_tried)
guest "systemctl unmask --runtime torngatd && systemctl start torngatd" || fail "masked: the unmask and start failed"
[ "$(agent_tried)" != "$before" ] || fail "masked: the agent was not started once unmasked"
merged && under_profiles "masked, then unmasked"
echo "ok: with the agent masked an install completes, says so and leaves it stopped; unmasked, it starts"
# Without profiles (Q168 a), and with profiles that do not load: not installed, ours back, its
# profiles loaded again and the agent restarted on the way out (the trap).
for n in noprofiles badprofiles; do
  before=$(agent_tried)
  if guest "torngat-install-extension /var/tmp/$n.raw" >"$work/out" 2>&1; then fail "$n: installed"; fi
  grep -qF 'does not merge or its AppArmor profiles do not load or it has none; putting the previous extension back' "$work/out" ||
    { cat "$work/out" >&2; fail "$n: unexpected outcome"; }
  merged && [ "$(merged_version)" = "$ours_v" ] && [ "$(guest "sha256sum <$ext")" = "$osum" ] || fail "$n: ours is not back in place and merged"
  guest test -s /usr/lib/torngat/apparmor.d/torngat-agent || fail "$n: ours's profiles are not merged"
  [ "$(agent_tried)" != "$before" ] || fail "$n: the agent was not restarted"
  under_profiles "$n refused"
  echo "ok: an extension $( [ $n = noprofiles ] && echo without profiles || echo whose profiles do not load) is not installed; ours is put back, its profiles loaded, the agent restarted"
done
# The parser's refusal names the broken file (rules/nft, where "not a rule" was added).
guest "journalctl -u torngat-apparmor -b --no-pager -o cat | grep -qE 'rules/nft.*syntax error|syntax error.*rules/nft'" ||
  fail "badprofiles: the loader did not refuse its rules"
no_failed_units
done_with
echo "PASS"
