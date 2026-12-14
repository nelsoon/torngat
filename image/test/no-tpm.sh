#!/usr/bin/env bash
# Test of the host image on a machine without a TPM.
#
#   SSH_KEY=KEY CERT=FILE image/test/no-tpm.sh IMAGE
#
# 1. First boot: the root is encrypted with a key on the boot partition. A node can only be set up with
#    that accepted, and it shows.
# 2. It boots again by itself. It cannot be sealed, also with Secure Boot on.
#    Its API answers with TLS on loopback (8080) and on the network (8443), not in plain HTTP.
# 3. Without the key file the root stays locked, and the image does not make another one.
# 4. A TPM added later changes nothing to an existing root: it does not use the key file.
# 5. Enrollment makes the root anew. Two attached copies of the image are refused.
#
# Needs and environment: see secure-boot.sh.
set -euo pipefail
img=${1:?usage: no-tpm.sh IMAGE}
: "${SSH_KEY:?set SSH_KEY to the private key of the image root user}"
here=$(cd "$(dirname "$0")" && pwd)
cert=$(realpath "${CERT:?set CERT to the certificate the image is signed with}")
port=${SSH_PORT:-2222}
. "$here/lib.sh"
export NO_TPM=1

start node /usr/share/OVMF/OVMF_VARS_4M.fd
expect_up "first boot"
[ "$(guest findmnt -no SOURCE /)" = /dev/mapper/root ] || fail "root is not on the encrypted volume"
[ "$(slots)" = password ] || fail "slots: $(slots)"
guest "test -e /var/lib/torngat-seal/unprotected && test ! -e $prov" || fail "markers"
no_failed_units
fp=$(admin_key "$work/admin.pem") || fail "making the administrator's key"
# Every argument init requires given, so that each refusal below is its own.
if guest torngatd init --roles controller,compute --name n1 --tpm optional --peer-address "$peer_address" --admin-key "$fp" >"$work/out" 2>&1; then fail "init on an unprotected root"; fi
grep -q 'key on the boot partition' "$work/out" || { cat "$work/out" >&2; fail "unexpected init refusal"; }
if guest torngatd init --roles controller,compute --name n1 --allow-unsealed-root --peer-address "$peer_address" --admin-key "$fp" >"$work/out" 2>&1; then fail "init without a TPM"; fi
grep -q 'no TPM answers' "$work/out" || { cat "$work/out" >&2; fail "unexpected init refusal"; }
shut_down

only_trusts "$cert" "$work/ours.fd"
cp "$work/ours.fd" "$work/node/vars.fd"
REUSE=1 start node "$work/ours.fd"
expect_up "second boot, Secure Boot on"
expect_enforced
if guest torngat-seal-root >"$work/out" 2>&1; then fail "sealed without a TPM"; fi
grep -q 'made without a TPM' "$work/out" || { cat "$work/out" >&2; fail "unexpected seal refusal"; }
guest torngatd init --roles controller,compute --name n1 --tpm optional --allow-unsealed-root --peer-address "$peer_address" --admin-key "$fp" >"$work/out" 2>&1 || { tail -3 "$work/out" >&2; fail "init"; }
guest systemctl start torngatd
# The API is TLS only, checked as api.torngat against the cluster CA. The request is made from the
# guest, with a copy of the test's administrator key (a test key, in a file only root reads).
guest 'umask 077 && cat >/root/admin.pem' <"$work/admin.pem"
ca_file=/var/lib/torngat/identity/ca.pem
tls_opts="-servername api.torngat -verify_hostname api.torngat -verify_return_error -no-CApath -no-CAstore -CAfile $ca_file"
nodes_over() { # HOST:PORT; prints the response to an authenticated GET
  guest 'printf "GET /v1/platform/nodes HTTP/1.0\r\nHost: api.torngat\r\n\r\n" |
    openssl s_client -quiet -cert /root/admin.pem -key /root/admin.pem -connect '"$1 $tls_opts"' 2>/dev/null'
}
for _ in $(seq 30); do
  nodes_over 127.0.0.1:8080 >"$work/nodes" 2>/dev/null || true
  grep -q disk-not-protected "$work/nodes" && break
  sleep 1
done
grep -q disk-not-protected "$work/nodes" || fail "the node does not show that its disk is not protected"

# The network listener (8443, every IPv4 address by default) answers like the loopback one on an address
# of the guest that is not loopback; neither listener speaks plain HTTP.
addr=$(guest "ip -4 -o addr show scope global | awk '{ split(\$4, a, \"/\"); print a[1]; exit }'")
[ -n "$addr" ] || fail "the guest has no address but loopback"
# -brief keeps the session's secrets out of the output; only the verification lines are kept.
guest "openssl s_client -brief -connect $addr:8443 $tls_opts </dev/null 2>&1 |
  grep -E '^(Verification|Verified peername|verify error)'" >"$work/handshake" || true
{ grep -qx 'Verification: OK' "$work/handshake" && grep -qx 'Verified peername: api.torngat' "$work/handshake"; } ||
  { cat "$work/handshake" >&2; fail "8443 on $addr: the handshake does not verify against the cluster CA as api.torngat"; }
echo "ok: 8443 on $addr: TLS verified against the cluster CA for api.torngat"
# HOST PORT: sends a plain request. Prints "connected" once the connection is made, then the reply.
# bash, for /dev/tcp. The reply ends with the server closing (cat's 0) or after 5 s (timeout's 124).
plain_probe() {
  guest bash -s -- "$1" "$2" <<'EOF'
exec 3<>/dev/tcp/$1/$2 || exit 3
echo connected
printf 'GET /v1/platform/nodes HTTP/1.0\r\n\r\n' >&3 || exit 4
timeout 5 cat <&3
rc=$?
[ "$rc" = 0 ] || [ "$rc" = 124 ] || exit 5
EOF
}
for target in 127.0.0.1:8080 "$addr:8443"; do
  rc=0
  plain_probe "${target%:*}" "${target#*:}" >"$work/plain" 2>"$work/plain.err" || rc=$?
  [ "$(head -n 1 "$work/plain")" = connected ] || { cat "$work/plain.err" >&2; fail "$target: no connection for a plain request"; }
  [ "$rc" = 0 ] || fail "$target: the plain request or its reply failed (status $rc)"
  # Not a pipeline: under pipefail, tail killed by grep's early exit would read as "no HTTP".
  if grep -aq 'HTTP/' <(tail -n +2 "$work/plain"); then fail "$target answered plain HTTP"; fi
done
echo "ok: plain HTTP gets no response on 127.0.0.1:8080 and 8443"
# s_client may close on the end of its input before the response comes: a few tries, same assertions.
for _ in $(seq 5); do
  nodes_over "$addr:8443" >"$work/nodes" 2>/dev/null || true
  { grep -aq '^HTTP/1.[01] 200' "$work/nodes" && grep -q disk-not-protected "$work/nodes"; } && break
  sleep 1
done
{ grep -aq '^HTTP/1.[01] 200' "$work/nodes" && grep -q disk-not-protected "$work/nodes"; } ||
  { head -c 300 "$work/nodes" >&2; fail "the authenticated call over 8443 on $addr failed"; }
echo "ok: authenticated API call over 8443 on $addr"
shut_down
echo "ok: runs without a TPM, accepted explicitly and shown"

esp=$(/usr/sbin/sfdisk -J "$work/node/disk.raw" | jq '.partitiontable.partitions[0].start * 512')
mcopy -n -i "$work/node/disk.raw@@$esp" ::/torngat/root.key "$work/root.key"
mdel -i "$work/node/disk.raw@@$esp" ::/torngat/root.key
REUSE=1 start node "$work/ours.fd"
expect_locked "no key file"
stop
mdir -b -i "$work/node/disk.raw@@$esp" ::/torngat >"$work/files" || fail "the directory is gone"
if grep -q root.key "$work/files"; then fail "another key was made"; fi
printf x | mcopy -i "$work/node/disk.raw@@$esp" - ::/torngat/root.key
REUSE=1 start node "$work/ours.fd"
for _ in $(seq 60); do
  alive
  if grep -aqs 'root.key on the boot partition is damaged' "$dir/serial.log"; then break; fi
  sleep 2
done
grep -aqs 'root.key on the boot partition is damaged' "$dir/serial.log" || fail "a damaged key file was accepted"
stop
[ "$(mtype -i "$work/node/disk.raw@@$esp" ::/torngat/root.key)" = x ] || fail "the damaged key file was written over"
mcopy -o -i "$work/node/disk.raw@@$esp" "$work/root.key" ::/torngat/root.key
REUSE=1 start node "$work/ours.fd"
expect_up "key file back"
guest test -e /var/lib/torngat/node.json || fail "state lost"
shut_down
echo "ok: locked without the key file, nothing written over"

mkdir -p "$work/node/tpm"
swtpm_setup --tpm2 --tpmstate "$work/node/tpm" --create-ek-cert --overwrite \
  --config "${XDG_CONFIG_HOME:-$HOME/.config}/swtpm_setup.conf" >"$work/swtpm.log" 2>&1
NO_TPM='' REUSE=1 start node "$work/ours.fd"
expect_locked "a TPM added to an unprotected root"
stop
REUSE=1 start node "$work/ours.fd"
expect_up "TPM removed again"
guest test -e /var/lib/torngat/node.json || fail "state lost"
done_with

# Enrollment: the root is made anew with the same key file.
virt-fw-vars -i /usr/share/OVMF/OVMF_VARS_4M.ms.fd -o "$work/setup.fd" -d PK >"$work/vars.log" 2>&1
start enroll "$work/setup.fd"
expect_up "Setup Mode"
uuid=$(guest "cryptsetup luksUUID $dev")
guest torngat-enroll-secure-boot >"$work/out" 2>&1 || { cat "$work/out" >&2; fail "enrollment"; }
shut_down
REUSE=1 start enroll "$work/setup.fd"
expect_up "after enrollment"
expect_enforced
[ "$(guest "cryptsetup luksUUID $dev")" != "$uuid" ] || fail "enrollment did not make the root anew"
guest 'test ! -e /sys/firmware/efi/efivars/FactoryReset-*' || fail "the factory reset request is still there"
done_with
echo "ok: enrollment"

# Two copies of the image attached: refused, with or without a TPM, until one is removed.
cp --sparse=always "$img" "$work/copy.raw"
for NO_TPM in 1 ''; do
  export NO_TPM
  qemu_args=(-drive "file=$work/copy.raw,if=virtio,format=raw")
  start "two$NO_TPM" /usr/share/OVMF/OVMF_VARS_4M.fd
  for _ in $(seq 60); do
    alive
    if guest true 2>/dev/null; then fail "booted with two copies of the image"; fi
    if grep -aqs 'two copies of this image' "$dir/serial.log"; then break; fi
    sleep 2
  done
  grep -aqs 'two copies of this image' "$dir/serial.log" || fail "two copies: no message (see $dir/serial.log)"
  stop
  qemu_args=()
  REUSE=1 start "two$NO_TPM" /usr/share/OVMF/OVMF_VARS_4M.fd
  expect_up "copy removed"
  done_with
done
cmp -s "$img" "$work/copy.raw" || fail "the copy was written to"
rm "$work/copy.raw"
echo "ok: refused with two copies of the image"
echo "PASS"
