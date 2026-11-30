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
#    B's extension (control), torngat-install-extension refuses it. MokIgnoreDB is set, with a warning.
# 2. After enrollment (Secure Boot on) the kernel trusts no firmware certificate. The root is sealed.
#    torngat-install-extension refuses B, V's leaf, E, R (systemd alone takes E and R: controls) and
#    ours with a byte of its data changed, and installs ours. The merge itself
#    (systemd-sysext.service) refuses V's leaf, R and a directory.
# 3. B's extension put in place by hand and MokIgnoreDB removed: the next boot unlocks the root by
#    itself (PCR 7 unchanged), the kernel trusts db again (control), the boot does not merge B's
#    extension, warns and sets MokIgnoreDB again. Ours installs again.
# 4. E's extension put in place by hand, its certificate in /etc/verity.d: the next boot unlocks by
#    itself and does not merge it.
# 5. Ours back: it merges at boot, PCR 7 unchanged, no failed units.
# 6. An image with kernel modules of its own (ZFS): MokIgnoreDB is removed, B is still refused.
#
# Run it as a normal user. Needs what secure-boot.sh needs; environment: see there. About 10 minutes.
set -euo pipefail
img=${1:?usage: extensions.sh IMAGE}
: "${SSH_KEY:?set SSH_KEY to the private key of the image root user}"
here=$(cd "$(dirname "$0")" && pwd)
cert=$(realpath "${CERT:?set CERT to the certificate the image is signed with}")
port=${SSH_PORT:-2222}
. "$here/lib.sh"

ext=/var/lib/extensions/torngat-platform.raw
mok=/sys/firmware/efi/efivars/MokIgnoreDB-605dab50-e046-4300-abb6-3dd810dd8b23
owner=7a3f2c1e-5d0b-4f6a-9c38-1b2e4d6f8a90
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

# Start and size (sectors) of our extension's partition of type TYPE.
part() { /usr/sbin/sfdisk -J "$work/ext-ours.raw" | jq -r --arg t "$1" '.partitiontable.partitions[] | select(.type == $t) | "\(.start) \(.size)"'; }
# Our extension with its root hash signed with NAME.key, as systemd-repart signs it.
resign() { # NAME
  local out=$work/ext-$1.raw start size
  cp --sparse=always "$work/ext-ours.raw" "$out"
  read -r start size < <(part 41092B05-9FC8-4523-994F-2DEF0408B176)
  dd if="$out" bs=512 skip="$start" count="$size" status=none | tr -d '\0' >"$work/sig.json"
  jq -j .rootHash "$work/sig.json" >"$work/roothash"
  openssl smime -sign -binary -noattr -md sha256 -outform DER -signer "$work/$1.crt" -inkey "$work/$1.key" \
    -in "$work/roothash" -out "$work/sig.der"
  jq -cj --arg f "$(openssl x509 -in "$work/$1.crt" -outform DER | sha256sum | cut -c1-64)" \
    --arg s "$(base64 -w0 "$work/sig.der")" '.certificateFingerprint = $f | .signature = $s' \
    "$work/sig.json" >"$work/sig.new"
  dd if=/dev/zero of="$out" bs=512 seek="$start" count="$size" conv=notrunc status=none
  dd if="$work/sig.new" of="$out" bs=512 seek="$start" conv=notrunc status=none
}
copy_in() { for n; do guest "cat >/var/tmp/$n.raw" <"$work/ext-$n.raw"; done; }
merged() { guest "test -x /usr/bin/torngatd && systemd-sysext status --no-pager | grep -q torngat-platform"; }
# Whether systemd alone (kernel, then its own verity.d) takes NAME: the control for each refusal.
systemd_takes() { # NAME
  guest "mkdir -p /run/probe && timeout 60 systemd-dissect --image-policy=root=signed+absent:usr=signed+absent \
    --mount /var/tmp/$1.raw /run/probe >/dev/null 2>&1 && test -e /run/probe/usr/bin/torngatd; r=\$?
    systemd-dissect --umount /run/probe 2>/dev/null; exit \$r"
}
install_refused() { # NAME
  if guest "torngat-install-extension /var/tmp/$1.raw" >"$work/out" 2>&1; then fail "$1: installed"; fi
  grep -q 'not signed by a certificate of this image' "$work/out" || { cat "$work/out" >&2; fail "$1: unexpected refusal"; }
  merged || fail "$1: our extension is gone after the refusal"
  echo "ok: torngat-install-extension refuses $1"
}
# Puts NAME in place of the installed extension by hand (a new file: the merged one stays intact).
place() { guest "cp /var/tmp/$1.raw $ext.new && mv $ext.new $ext"; }
# The same, then the merge as torngat-install-extension and the boot run it.
merge_refused() { # NAME
  place "$1"
  if guest "systemctl reset-failed systemd-sysext; systemctl restart systemd-sysext" 2>/dev/null; then
    fail "$1: merged"
  fi
  guest "journalctl -u systemd-sysext -n 20 -o cat" | grep -q 'not signed by a certificate of this image' ||
    fail "$1: not refused by check-extensions"
  if merged; then fail "$1: something is merged"; fi
  echo "ok: the merge refuses $1"
}
put_back() { guest "torngat-install-extension /var/tmp/ours.raw" >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "ours: not installed"; }; merged || fail "ours: not merged"; }
platform_keys() { guest "awk '\$8 == \"keyring\" && \$9 == \".platform:\" { print \$10 }' /proc/keys"; }
pcr7() { guest cat /sys/class/tpm/tpm0/pcr-sha256/7; }
warned() { guest "journalctl -b -u systemd-sysext -o cat" | grep -q "$1"; }

start node "$work/setup.fd"
expect_up "first boot"
merged || fail "our extension is not merged at the first boot"
guest "test -e $mok" || fail "MokIgnoreDB not set"
warned 'MokIgnoreDB was missing: set' || fail "no warning that MokIgnoreDB was set"
[ "$(platform_keys)" != empty ] || fail "the kernel trusts no db certificate at the first boot: the controls below would prove nothing"
warned 'the kernel trusts the firmware' || fail "no warning that the kernel trusts db"
guest "cat $ext" >"$work/ext-ours.raw"
for n in B Vleaf E R; do resign "$n"; done
# Ours with one byte of its data changed: still signed, but not what the signed root hash describes.
cp --sparse=always "$work/ext-ours.raw" "$work/ext-changed.raw"
read -r start _ < <(part 4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709)
printf x | dd of="$work/ext-changed.raw" bs=1 seek=$((start * 512 + 8192)) conv=notrunc status=none
copy_in B
systemd_takes B || fail "control: systemd does not take B's extension while the kernel trusts db"
install_refused B
guest torngat-enroll-secure-boot >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "enrollment"; }
shut_down
echo "ok: first boot"

REUSE=1 start node "$work/setup.fd"
expect_up "after enrollment"
expect_enforced
[ "$(platform_keys)" = empty ] || fail "the kernel still trusts db certificates: $(platform_keys)"
guest "test -e /var/lib/torngat-seal/sealable" || fail "not sealable"
guest torngat-seal-root >/dev/null 2>"$work/seal.err" || { cat "$work/seal.err" >&2; fail "sealing"; }
[ "$(slots)" = "recovery tpm2" ] || fail "slots after sealing: $(slots)"
pcr=$(pcr7)
copy_in ours B Vleaf E R changed
guest "mkdir -p /etc/verity.d /run/verity.d" && guest "cat >/etc/verity.d/E.crt" <"$work/E.crt" &&
  guest "cat >/run/verity.d/R.crt" <"$work/R.crt"
if systemd_takes B; then fail "the kernel still takes B's extension"; fi
systemd_takes E || fail "control: systemd does not take E's extension (/etc/verity.d)"
systemd_takes R || fail "control: systemd does not take R's extension (/run/verity.d)"
for n in B Vleaf E R; do install_refused "$n"; done
if guest "torngat-install-extension /var/tmp/changed.raw" >"$work/out" 2>&1; then fail "changed: installed"; fi
grep -q 'does not match its signed root hash' "$work/out" || { cat "$work/out" >&2; fail "changed: unexpected refusal"; }
echo "ok: torngat-install-extension refuses ours with its data changed"
put_back
echo "ok: torngat-install-extension installs ours"
merge_refused Vleaf
put_back
merge_refused R
put_back
guest "mkdir -p /run/extensions/probe/usr/lib/extension-release.d && echo ID=_any \
  >/run/extensions/probe/usr/lib/extension-release.d/extension-release.probe"
if guest "systemctl restart systemd-sysext" 2>/dev/null; then fail "a directory extension merged"; fi
guest "journalctl -u systemd-sysext -n 20 -o cat" | grep -q 'a directory, not a signed image' || fail "directory: not refused"
guest "rm -r /run/extensions/probe /run/verity.d/R.crt"
put_back
echo "ok: the merge refuses a directory extension"
place B
guest "chattr -i $mok && rm $mok"
shut_down

REUSE=1 start node "$work/setup.fd"
expect_up "MokIgnoreDB removed (sealed root)"
[ "$(pcr7)" = "$pcr" ] || fail "PCR 7 changed"
[ "$(platform_keys)" != empty ] || fail "the kernel trusts no db certificate without MokIgnoreDB"
systemd_takes B || fail "control: systemd does not take B's extension without MokIgnoreDB"
if merged; then fail "B's extension merged at boot"; fi
guest "journalctl -b -u systemd-sysext -o cat" | grep -q 'not signed by a certificate of this image' ||
  fail "B at boot: not refused by check-extensions"
warned 'MokIgnoreDB was missing: set' || fail "MokIgnoreDB: no warning"
warned 'the kernel trusts the firmware' || fail "keyring: no warning"
guest "test -e $mok" || fail "MokIgnoreDB not set again"
put_back
place E
shut_down
echo "ok: without MokIgnoreDB, unlocks by itself, B not merged at boot, MokIgnoreDB set again"

REUSE=1 start node "$work/setup.fd"
expect_up "E installed by hand"
[ "$(platform_keys)" = empty ] || fail "the kernel trusts db certificates again"
if merged; then fail "E's extension merged at boot"; fi
guest "journalctl -b -u systemd-sysext -o cat" | grep -q 'not signed by a certificate of this image' ||
  fail "E at boot: not refused by check-extensions"
put_back
guest "rm /etc/verity.d/E.crt"
shut_down
echo "ok: E (/etc/verity.d) not merged at boot"

REUSE=1 start node "$work/setup.fd"
expect_up "ours back"
merged || fail "our extension is not merged at boot"
[ "$(pcr7)" = "$pcr" ] || fail "PCR 7 changed"
if warned 'check-extensions'; then fail "unexpected warnings: $(guest 'journalctl -b -u systemd-sysext -o cat')"; fi
no_failed_units
echo "ok: ours merges at boot"
# An image with kernel modules of its own (ZFS, signed with the image key, which the kernel finds only
# in db): MokIgnoreDB is removed, the check still decides alone. Shown by hiding the modules directory.
k=$(guest uname -r)
guest "mount -t tmpfs tmpfs /usr/lib/modules/$k && mkdir /usr/lib/modules/$k/updates &&
  : >/usr/lib/modules/$k/updates/zfs.ko"
guest /usr/lib/torngat/check-extensions >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "own modules: refused"; }
guest "/usr/lib/torngat/check-extensions /var/tmp/B.raw" >/dev/null 2>&1 && fail "own modules: B accepted"
guest "umount /usr/lib/modules/$k"
grep -q 'MokIgnoreDB removed' "$work/out" || { cat "$work/out" >&2; fail "own modules: MokIgnoreDB not removed"; }
if guest "test -e $mok"; then fail "own modules: MokIgnoreDB still there"; fi
guest /usr/lib/torngat/check-extensions 2>&1 | grep -q 'MokIgnoreDB was missing: set' || fail "MokIgnoreDB not set again"
guest "test -e $mok" || fail "MokIgnoreDB not set again"
done_with
echo "ok: an image with its own kernel modules keeps db, the check still refuses B"
echo "PASS"
