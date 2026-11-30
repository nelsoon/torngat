#!/usr/bin/env bash
# An image built with --zfs and the firmware's db: its ZFS modules are signed with the image key,
# which the kernel trusts for modules only through db, so such an image keeps db (no MokIgnoreDB) and
# check-extensions alone decides which extensions merge (see extensions.sh for the rest).
#
#   SSH_KEY=KEY CERT=FILE image/test/zfs-db.sh IMAGE
#
# 1. A machine that never ran an image without ZFS: zfs loads, MokIgnoreDB is not set, the kernel
#    trusts db, and an extension signed by B (a certificate in db), which systemd alone takes
#    (control), is refused.
# 2. MokIgnoreDB left by an image without ZFS: on the next boot zfs does not load, the boot removes the
#    variable and says so; on the boot after, zfs loads again.
#
# Run it as a normal user, with an image built with --zfs. Needs what extensions.sh needs.
set -euo pipefail
img=${1:?usage: zfs-db.sh IMAGE}
: "${SSH_KEY:?set SSH_KEY to the private key of the image root user}"
here=$(cd "$(dirname "$0")" && pwd)
cert=$(realpath "${CERT:?set CERT to the certificate the image is signed with}")
port=${SSH_PORT:-2222}
. "$here/lib.sh"

ext=/var/lib/extensions/torngat-platform.raw
mok=/sys/firmware/efi/efivars/MokIgnoreDB-605dab50-e046-4300-abb6-3dd810dd8b23
owner=7a3f2c1e-5d0b-4f6a-9c38-1b2e4d6f8a90
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=zfs test B" -keyout "$work/B.key" \
  -out "$work/B.crt" 2>/dev/null
virt-fw-vars -i /usr/share/OVMF/OVMF_VARS_4M.fd -o "$work/vars.fd" --secure-boot --set-pk "$owner" "$cert" \
  --add-kek "$owner" "$cert" --add-db "$owner" "$cert" --add-db "$owner" "$work/B.crt" >"$work/vars.log" 2>&1 ||
  { cat "$work/vars.log" >&2; fail "virt-fw-vars"; }
zfs_loads() { guest 'modprobe zfs 2>&1 && test -e /dev/zfs' >"$work/modprobe" 2>&1; }
warned() { local out; out=$(guest "journalctl -b -u systemd-sysext -o cat"); grep -qF -- "$1" <<<"$out"; }

start node "$work/vars.fd"
expect_up "first boot"
expect_enforced
guest 'compgen -G "/usr/lib/modules/*/updates/zfs.ko" >/dev/null' || fail "not an image built with --zfs"
if guest "test -e $mok"; then fail "MokIgnoreDB set on an image with ZFS"; fi
zfs_loads || { cat "$work/modprobe" >&2; fail "zfs does not load"; }
# Ours, with its root hash signed by B.
guest "cat $ext" >"$work/B.raw"
read -r start size < <(/usr/sbin/sfdisk -J "$work/B.raw" | jq -r '.partitiontable.partitions[] |
  select(.type == "41092B05-9FC8-4523-994F-2DEF0408B176") | "\(.start) \(.size)"')
dd if="$work/B.raw" bs=512 skip="$start" count="$size" status=none | tr -d '\0' >"$work/sig.json"
jq -j .rootHash "$work/sig.json" >"$work/roothash"
openssl smime -sign -binary -noattr -md sha256 -outform DER -signer "$work/B.crt" -inkey "$work/B.key" \
  -in "$work/roothash" -out "$work/sig.der"
jq -cj --arg f "$(openssl x509 -in "$work/B.crt" -outform DER | sha256sum | cut -c1-64)" \
  --arg s "$(base64 -w0 "$work/sig.der")" '.certificateFingerprint = $f | .signature = $s' "$work/sig.json" >"$work/sig.new"
dd if=/dev/zero of="$work/B.raw" bs=512 seek="$start" count="$size" conv=notrunc status=none
dd if="$work/sig.new" of="$work/B.raw" bs=512 seek="$start" conv=notrunc status=none
guest "cat >/var/tmp/B.raw" <"$work/B.raw"
# The kernel trusts db here, so systemd alone takes B's extension (control).
[ "$(guest "awk '\$8 == \"keyring\" && \$9 == \".platform:\" { print \$10 }' /proc/keys")" != empty ] ||
  fail "the kernel trusts no db certificate: the control would prove nothing"
guest "mkdir -p /run/probe && timeout 60 systemd-dissect --image-policy=root=signed+absent:usr=signed+absent \
  --mount /var/tmp/B.raw /run/probe >/dev/null 2>&1 && test -x /run/probe/usr/bin/torngatd; r=\$?
  systemd-dissect --umount /run/probe 2>/dev/null; exit \$r" || fail "control: systemd does not take B's extension"
if guest "torngat-install-extension /var/tmp/B.raw" >"$work/out" 2>&1; then fail "B: installed"; fi
grep -qF 'not signed by a certificate of this image' "$work/out" || { cat "$work/out" >&2; fail "B: unexpected refusal"; }
echo "ok: zfs loads, no MokIgnoreDB, B refused"

# What an image without ZFS leaves in the firmware.
guest "printf '\\007\\000\\000\\000\\001' >$mok"
shut_down
REUSE=1 start node "$work/vars.fd"
expect_up "MokIgnoreDB left by another image"
if zfs_loads; then fail "zfs loads although the kernel does not trust db"; fi
grep -q 'Key was rejected' "$work/modprobe" || { cat "$work/modprobe" >&2; fail "zfs: unexpected error"; }
warned 'MokIgnoreDB removed' || fail "no message that MokIgnoreDB was removed"
if guest "test -e $mok"; then fail "MokIgnoreDB still there"; fi
shut_down
echo "ok: with MokIgnoreDB left by another image zfs does not load, and the variable is removed"
REUSE=1 start node "$work/vars.fd"
expect_up "next boot"
zfs_loads || { cat "$work/modprobe" >&2; fail "zfs does not load after the variable was removed"; }
done_with
echo "ok: zfs loads on the boot after"
echo "PASS"
