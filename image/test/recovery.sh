#!/usr/bin/env bash
# Recovery test for the host image: an instance and its volumes come back after an agent restart, a
# host reboot and a power cut, and no write its guest was told is on disk is lost.
#
#   SSH_KEY=KEY image/test/recovery.sh IMAGE
#
# Same host and environment as images.sh (internet access: the Debian 13 cloud image is downloaded
# here, its checksum taken from Debian's SHA512SUMS), plus qemu-img, mtools and sfdisk. With
# DRIVER=zfs (an image built with --zfs), the pool is a ZFS pool instead of an LVM volume group.
#
# The guest: the Debian image, with a NoCloud seed for cloud-init on its EFI partition (relabelled
# CIDATA; the firmware finds it by its type, cloud-init by its label). At each boot it writes a
# small program that numbers 4 KiB records on the instance's data disk: each is written with
# O_DSYNC and fdatasync, and only then is `TGACK n` written to the serial console. At its start it
# reads the records back and writes `TGHAVE k BOOT-ID`: the records 1..k are all there and right. The test
# reads the console log through the node; an ACK it has read is one the guest was told is on disk.
#
# The steps, each checked by the instance's guest and by the API:
#   1. torngatd restarted: QEMU goes on (same process), the guest keeps writing.
#   2. the node rebooted (cleanly): the guest is shut down first (not killed), the instance starts
#      again, the guest finds every record.
#   3. the power cut (QEMU of the node killed with SIGKILL while the guest writes): the node boots
#      again on its disk, the instance starts again, the guest finds every acknowledged record.
#
# What a power cut loses here is what was in the node's memory: its page cache, ZFS's open
# transaction group, dm-crypt's and LVM's queues. Writes the node had sent to its virtual disk are
# kept (they are in this host's page cache): see power-loss.sh for what that does not cover.
set -euo pipefail
img=$(realpath "${1:?usage: recovery.sh IMAGE}")
: "${SSH_KEY:?set SSH_KEY to the private key of the image root user}"
NAME=recovery
. "$(dirname "$0")/api.sh"
# sfdisk is in /usr/sbin; it only reads a file here.
PATH=$PATH:/usr/sbin:/sbin
for t in qemu-img mlabel mcopy sfdisk jq; do command -v "$t" >/dev/null || fail "needs $t"; done
driver=${DRIVER:-lvm}

echo "== guest image"
base=https://cloud.debian.org/images/cloud/trixie/latest
file=debian-13-genericcloud-amd64.qcow2
sha=$(curl -fsS "$base/SHA512SUMS" | awk -v f="$file" '$2 == f {print $1}')
[ "${#sha}" = 128 ] || fail "no checksum for $file"
curl -fsSL -o "$work/debian.qcow2" "$base/$file"
[ "$(sha512sum "$work/debian.qcow2" | cut -d' ' -f1)" = "$sha" ] || fail "checksum of $file"
qemu-img convert -O raw "$work/debian.qcow2" "$work/guest.raw"
rm "$work/debian.qcow2"
# The EFI system partition.
esp=$(sfdisk -J "$work/guest.raw" | jq -r '.partitiontable | .sectorsize as $s
  | .partitions[] | select(.type == "C12A7328-F81F-11D2-BA4B-00A0C93EC93B") | .start * ($s // 512)')
[ -n "$esp" ] || fail "no EFI system partition in $file"
cat >"$work/meta-data" <<'EOF'
instance-id: recovery-test
local-hostname: recovery
EOF
cat >"$work/user-data" <<'EOF'
#cloud-config
write_files:
  - path: /usr/local/bin/tg-records
    permissions: "0755"
    content: |
      #!/usr/bin/python3
      # Numbered records on the data disk (the 1 GiB one): checked at start, then written on.
      import os, sys, time
      BLOCK = 4096
      def disk():
          for d in sorted(os.listdir("/sys/block")):
              if d.startswith("vd") and open(f"/sys/block/{d}/size").read().strip() == str(2 << 20):
                  return f"/dev/{d}"
          return None
      def record(n):
          return f"TGREC {n:08d}\n".encode().ljust(BLOCK, b".")
      def console(line):
          with open("/dev/ttyS0", "w") as t:
              # On a line of its own, whatever the console held before.
              t.write("\n" + line + "\n")
              t.flush()
      while (dev := disk()) is None:
          time.sleep(1)
      fd = os.open(dev, os.O_RDWR | os.O_DSYNC)
      k = 0
      while k + 1 < (2 << 30) // BLOCK and os.pread(fd, BLOCK, (k + 1) * BLOCK) == record(k + 1):
          k += 1
      boot = open("/proc/sys/kernel/random/boot_id").read().strip()
      console(f"TGHAVE {k} {boot}")
      n = k
      while True:
          n += 1
          os.pwrite(fd, record(n), n * BLOCK)
          os.fdatasync(fd)
          console(f"TGACK {n}")
          time.sleep(0.02)
  - path: /etc/systemd/system/tg-records.service
    content: |
      [Unit]
      Description=Numbered records on the data disk
      [Service]
      ExecStart=/usr/local/bin/tg-records
      [Install]
      WantedBy=multi-user.target
runcmd:
  # On the disk before it runs: a power cut must not take the program away.
  - [sync]
  - [systemctl, daemon-reload]
  - [systemctl, enable, --now, tg-records.service]
EOF
mlabel -i "$work/guest.raw@@$esp" ::CIDATA
mcopy -i "$work/guest.raw@@$esp" "$work/meta-data" "$work/user-data" ::/
qemu-img convert -O qcow2 "$work/guest.raw" "$work/guest.qcow2"
rm "$work/guest.raw"
echo "ok: $file with a NoCloud seed"

truncate -s 10G "$work/data.raw"
qemu_args+=(-drive "file=$work/data.raw,if=none,id=data,format=raw" -device "virtio-blk-pci,drive=data,serial=data")
boot_node

make_pool "$driver"
call POST "/v1/platform/volumeTypes?volume_type_id=std" '{"spec": {"pools": ["n1-data"]}}' >/dev/null

echo "== upload"
project=/v1/orgs/acme/projects/web
sum=$(sha256sum "$work/guest.qcow2" | cut -d' ' -f1)
call POST "$project/images?image_id=guest" \
  "{\"spec\": {\"source\": {\"checksum\": {\"sha256\": \"$sum\"}}, \"volume_type\": \"std\"}}" >/dev/null
split -b 64M -d -a 4 "$work/guest.qcow2" "$work/part."
rm "$work/guest.qcow2"
for p in "$work"/part.*; do
  n=$((10#${p##*.} + 1))
  c=$(curl -s -m 600 -X PUT -o /dev/null -w '%{http_code}' \
    --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") \
    --data-binary "@$p" "http://127.0.0.1:$api_port$project/images/guest/upload/parts/$n") || c="curl: $?"
  [ "$c" = 200 ] || fail "part $n: $c"
  rm "$p"
done
call POST "$project/images/guest/upload:finish" >/dev/null
imported() { [ "$(call GET "$project/images/guest" | jq -r .status.phase)" = ready ]; }
until_true "the guest image imported" 900 imported
echo "ok: uploaded and imported"

echo "== instance"
call POST "$project/volumes?volume_id=records" '{"spec": {"volume_type": "std", "size_gib": 1}}' >/dev/null
call POST "$project/instances?instance_id=vm" '{"spec": {"vcpus": 2, "memory_mib": 1024,
  "boot_disk": {"volume_type": "std", "size_gib": 4, "image": {"name": "guest"}},
  "disks": [{"volume": "records"}]}}' >/dev/null
vm() { call GET "$project/instances/vm"; }
running() { [ "$(vm | jq -r .status.phase)" = running ]; }
until_true "the instance running" 300 running
uid=$(vm | jq -r .metadata.uid)
log=/var/lib/torngat-vm/$uid/console.log
qemu_pid() { guest systemctl show -P MainPID "torngat-vm-$uid.service"; }
# The console log is cut to its last MiB: the test keeps what it has read, each line once, in order.
seen=$work/console.seen
: >"$seen"
read_console() {
  local new
  # Its end only: it is read every second or so.
  # Whole lines only: the first one read is cut, the last one may still be being written.
  new=$(guest "tail -c 65536 $log | tail -n +2 | head -n -1 | tr -d '\\r' |
    grep -aE '^TG(ACK [0-9]+|HAVE [0-9]+ [0-9a-f-]{36})\$'" 2>/dev/null) || return 0
  awk -v old="$seen" 'FILENAME == old { s[$0]; next } !($0 in s) { s[$0]; print }' "$seen" - <<<"$new" >>"$seen"
}
acked() { read_console; awk '$1 == "TGACK" { if ($2 > m) m = $2 } END { print m + 0 }' "$seen"; }
haves() { read_console; grep -c '^TGHAVE' "$seen" || true; }
last_have() { grep '^TGHAVE' "$seen" | tail -n 1 | cut -d' ' -f2; }
down() { ! guest true 2>/dev/null; }
writing() { [ "$(acked)" -gt "${1:-0}" ]; }
for _ in $(seq 600); do writing && break; sleep 1; done
writing || {
  guest "tail -c 4000 $log" | tr -cd '[:print:]\n' >&2
  fail "the guest does not write records"
}
[ "$(haves)" -ge 1 ] || fail "no TGHAVE from the guest"
echo "ok: the guest writes records ($(acked) acknowledged)"

# The instance and its volumes as the API shows them, after a recovery.
back() { # HAVES-BEFORE
  until_true "the instance running again" 600 running
  newer() { [ "$(haves)" -gt "$1" ]; }
  until_true "the guest started again" 600 newer "$1"
  for v in records vm-boot; do
    s=$(call GET "$project/volumes/$v" | jq -c .status)
    [ "$(jq -r .attached_to <<<"$s")" = "$uid" ] || fail "$v: $s"
  done
}

echo "== agent restart"
pid=$(qemu_pid)
n=$(acked)
h=$(haves)
guest systemctl restart torngatd
until_true "API" 60 api_up
until_true "the guest writing on" 60 writing "$((n + 20))"
[ "$(qemu_pid)" = "$pid" ] || fail "QEMU was restarted"
[ "$(haves)" = "$h" ] || fail "the guest was restarted"
running || fail "instance: $(vm | jq -c .status)"
echo "ok: the instance runs on through an agent restart"


echo "== reboot"
n=$(acked)
h=$(haves)
# The guest's systemd says so on its console when it shuts down (its kernel's own line is not shown).
downs() {
  local n
  n=$(guest "grep -ac 'Reached target.*System Shutdown' $log || true" 2>/dev/null)
  echo "${n:-0}"
}
d=$(downs)
guest systemctl reboot || true
until_true "the node going down" 120 down
until_true "SSH" 300 ssh_up
open_forward
back "$h"
k=$(last_have)
[ "$k" -ge "$n" ] || fail "after a reboot the guest has $k records, $n were acknowledged"
[ "$(downs)" -gt "$d" ] || fail "the guest was not shut down with the node (its console: $log)"
echo "ok: back after a reboot (the guest shut down first), $k records (at least the $n acknowledged)"

echo "== power cut"
until_true "the guest writing on" 120 writing "$((k + 50))"
h=$(haves)
n=$(acked)
kill -9 "$(cat "$work/qemu.pid")"
wait "$boot_pid" 2>/dev/null || true
kill "$fwd_pid" 2>/dev/null || true
# swtpm exits once QEMU is gone: the next boot must not race it for its state.
for _ in $(seq 50); do pgrep -f "swtpm.*$work" >/dev/null || break; sleep 0.1; done
start_node 1
open_forward
back "$h"
k=$(last_have)
[ "$k" -ge "$n" ] || fail "after a power cut the guest has $k records, $n were acknowledged"
node=$(call GET /v1/platform/nodes/n1 | jq -r .status.phase)
[ "$node" = active ] || fail "node: $node"
echo "ok: back after a power cut, $k records (at least the $n acknowledged)"

call DELETE "$project/instances/vm" >/dev/null
gone() { [ "$(code "$(api GET "$project/volumes/vm-boot")")" = 404 ]; }
until_true "boot disk deleted" 120 gone
ok=1
echo PASS
