#!/usr/bin/env bash
# Runs web-unit.sh as root on the systemd and the kernel of a built image, and shows that it fails for a unit
# that lacks one of its lines. For a change of systemd in the image: SocketBindDeny= and its like are left
# out without a word where a systemd cannot do them, and the workflow web-unit runs on another one.
#   image/test/web-unit-vm.sh RAW TORNGATD
# RAW: a host image of image/build.sh, only read. TORNGATD: built on this machine (cargo build -p torngatd).
# Without root. Needs KVM, qemu, busybox (static), cpio, zstd, xz, strip (binutils), sfdisk (fdisk),
# python3 with its library, and about 3 GB
# of a temporary directory. The machine has the image's /usr, with python3 and TORNGATD of this one beside
# it, no network and no disk that it can write. Some three minutes, more on a busy one.
set -euo pipefail
raw=$(realpath "${1:?RAW}") program=$(realpath "${2:?TORNGATD}")
repo=$(cd "$(dirname "$0")/../.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "web-unit-vm: $*" >&2; exit 1; }

# The image's /usr, and the kernel and the modules of its boot entry.
python3 -I - "$raw" "$t" <<'PY' || fail "cannot read $raw"
import json, mmap, struct, subprocess, sys
raw, out = sys.argv[1:]
parts = json.loads(subprocess.run(["/usr/sbin/sfdisk", "-J", raw], check=True, capture_output=True).stdout)["partitiontable"]["partitions"]
kinds = {"C12A7328-F81F-11D2-BA4B-00A0C93EC93B": "esp", "8484680C-9521-48C6-9C11-B0720656F69E": "usr"}
at = {kinds[p["type"]]: (p["start"] * 512, p["size"] * 512) for p in parts if p["type"] in kinds and p.get("name") != "_empty"}
with open(raw, "rb") as f:
    disk = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    start, size = at["usr"]
    with open(f"{out}/usr.img", "wb") as usr:
        for i in range(start, start + size, 1 << 24): usr.write(disk[i:min(i + (1 << 24), start + size)])
    # The program that has the sections .linux and .initrd, on a sector of the boot partition: a file of a new
    # FAT is in one piece.
    start, size = at["esp"]
    i, found = start, False
    while not found and (i := disk.find(b"MZ", i, start + size)) >= 0:
        pe = i + struct.unpack_from("<I", disk, i + 0x3C)[0]
        if i % 512 == 0 and disk[pe : pe + 4] == b"PE\0\0":
            count, optional = struct.unpack_from("<H", disk, pe + 6)[0], struct.unpack_from("<H", disk, pe + 20)[0]
            sections = {}
            for k in range(count):
                name, length, _, _, where = struct.unpack_from("<8sIIII", disk, pe + 24 + optional + 40 * k)
                sections[name.rstrip(b"\0")] = disk[i + where : i + where + length]
            if found := {b".linux", b".initrd"} <= sections.keys():
                for name in (b".linux", b".initrd"):
                    with open(out + "/" + name.decode()[1:], "wb") as part: part.write(sections[name])
        i += 2
    if not found: sys.exit("no boot entry")
PY
"$repo/image/extract-initrd.py" "$t/initrd" "$t/boot" "$t/all" '*/crc32c*.ko.xz' '*/libcrc32c.ko.xz' '*/erofs.ko.xz' \
  '*/overlay.ko.xz' '*/virtio_blk.ko.xz' >/dev/null
rm "$t/all" "$t/initrd"
new=$t/new
mkdir -p "$new"/{bin,proc,sys,dev,ro,root,modules,add/{etc/ssl,etc/systemd/system,usr/bin,usr/local/bin,opt/own/lib,work}}
cp "$(command -v busybox)" "$new/bin/busybox"
find "$t/boot" -name '*.ko.xz' | while read -r m; do xz -dc "$m" >"$new/modules/$(basename "$m" .xz)"; done

# python3 and torngatd with the libraries of this machine, which the image's own programs do not see.
own=$new/add/opt/own
python=$(realpath "$(command -v python3)")
cp "$python" "$own/python3"
cp "$program" "$own/torngatd"
strip --strip-debug "$own/torngatd"
library=$(python3 -I -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')
cp -aL "$library" "$own/lib/" 2>/dev/null || true
rm -rf "$own/lib/${library##*/}"/{test,idlelib,tkinter,ensurepip}
find "$python" "$program" "$library/lib-dynload" -type f -exec ldd {} + | awk '$3 ~ /^\// { print $3 }' | sort -u |
  while read -r l; do cp -L "$l" "$own/lib/"; done
cp -L /lib64/ld-linux-x86-64.so.2 "$own/ld"
for p in bin/python3 local/bin/torngatd; do
  printf '#!/bin/sh\nexec /opt/own/ld --library-path /opt/own/lib /opt/own/%s "$@"\n' "${p##*/}" >"$new/add/usr/$p"
  chmod 755 "$new/add/usr/$p"
done

printf 'root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534::/:/usr/sbin/nologin\n' >"$new/add/etc/passwd"
printf 'root:x:0:\nnogroup:x:65534:\nadm:x:4:\nsystemd-journal:x:101:\nutmp:x:43:\n' >"$new/add/etc/group"
echo 0123456789abcdef0123456789abcdef >"$new/add/etc/machine-id"
echo ID=check >"$new/add/etc/os-release"
cp -L /etc/ssl/openssl.cnf "$new/add/etc/ssl/"
mkdir -p "$new"/add/work/{image/test,web}
cp "$repo/image/test/web-unit.sh" "$new/add/work/image/test/"
cp "$repo/web/sites.json" "$new/add/work/web/"
cp "$repo/image/sysext/tree/usr/lib/systemd/system/torngat-web.service" "$new/add/work/"
cp "$repo/image/mkosi.extra/usr/lib/sysusers.d/torngat.conf" "$new/add/work/sysusers.conf"
cp "$repo/image/mkosi.extra/usr/lib/sysctl.d/80-torngat.conf" "$new/add/work/sysctl.conf"
cat >"$new/add/work/run.sh" <<'EOF'
export PATH=/usr/bin:/usr/sbin
# Packets as on a network: with loopback's of 64 KB, clients that send into a full window wait on timers.
ip link set lo up mtu 1500
echo "vm: $(systemctl --version | head -1), kernel $(uname -r), lockdown $(cat /sys/kernel/security/lockdown)"
systemd-sysusers /work/sysusers.conf
# The kernel's settings for the network alone.
while IFS='= ' read -r k v; do case $k in net.*) echo "$v" >"/proc/sys/${k//.//}" ;; esac; done </work/sysctl.conf
[ "$(cat /proc/sys/net/ipv4/tcp_fastopen)" = 0 ] || echo "vm: FAILED TCP Fast Open is not off, as the image has it"
# Another program on port 443 of the machine, as on GitHub's runners (their proxy is on 127.0.0.2:443).
python3 -I -c 'import socket, time; s = socket.create_server(("127.0.0.2", 443)); print("vm: port 443 is taken", flush=True); time.sleep(1e6)' >/work/taken &
until [ -s /work/taken ]; do sleep 0.1; done
cat /work/taken
try() { # NAME SED-EXPRESSION SAYS: web-unit.sh on the unit with that change, and what it is to say
  mkdir -p "/work/$1/image" "/work/$1/web"
  cp /work/web/sites.json "/work/$1/web/"
  sed -e "$2" /work/torngat-web.service >"/work/$1/image/unit.service"
  bash /work/image/test/web-unit.sh "/work/$1/image/unit.service" /usr/local/bin/torngatd >/work/said 2>&1
  sed -n "s/^web-unit: NOTE/vm: $1: NOTE/p" /work/said
  if grep -q "^web-unit: $3" /work/said; then echo "vm: ok $1"; else echo "vm: FAILED $1"; tail -20 /work/said; fi
}
try the-unit '' 'all checks passed'
try no-SocketBindDeny '/^SocketBindDeny/d' 'the ports that it gets are not 443 alone'
try one-port-more 's/^SocketBindAllow=.*/&\nSocketBindAllow=tcp:8446/' 'the ports that it gets are not 443 alone'
try connections 's/~connect @aio/~@aio/' 'a connection outward does not end it'
try io_uring 's/ @aio//' 'it gets an io_uring'
try the-other-key 's|-/etc/torngat/tls/api ||' "it reads the key of the API's name"
try writes 's/^ProtectSystem=.*/ProtectSystem=no/' 'it may write in'
try no-network 's/^PrivateTmp=.*/&\nPrivateNetwork=yes/' "the unit is not in the machine's network"
echo "vm: done"
systemctl poweroff -ff
EOF
cat >"$new/add/etc/systemd/system/check.service" <<'EOF'
[Unit]
DefaultDependencies=no
Wants=systemd-journald.service tmp.mount
After=systemd-journald.service tmp.mount
[Service]
Type=oneshot
WorkingDirectory=/work
ExecStart=/bin/bash /work/run.sh
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
EOF
printf '[Unit]\nWants=check.service\n' >"$new/add/etc/systemd/system/check.target"
cat >"$new/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev
for _ in 1 2 3; do for m in /modules/*.ko; do insmod "$m" 2>/dev/null; done; done
until [ -b /dev/vda ]; do sleep 0.1; done
mount -t erofs -o ro /dev/vda /ro || poweroff -f
mount -t tmpfs t /root
cd /root && mkdir usr up work-usr var var/log var/lib run proc sys dev tmp root home efi boot
cp -a /add/usr/. up/
mount -t overlay -o lowerdir=/ro,upperdir=/root/up,workdir=/root/work-usr o usr || poweroff -f
cp -a /add/etc /add/work /add/opt .
for l in bin sbin lib lib64; do ln -s "usr/$l" "$l"; done
umount /proc /sys; mount --move /dev dev
exec switch_root /root /usr/lib/systemd/systemd
EOF
chmod 755 "$new/init"
(cd "$new" && find . | cpio -o -H newc -R 0:0 --quiet | zstd -q -3 -T0 -o "$t/new.cpio.zst")
rm -rf "$new"
timeout 2400 qemu-system-x86_64 -enable-kvm -cpu host -m 8G -smp 4 -nographic -no-reboot -nic none \
  -kernel "$t/linux" -initrd "$t/new.cpio.zst" -drive "file=$t/usr.img,if=virtio,format=raw,readonly=on" \
  -append "console=ttyS0 quiet lockdown=confidentiality systemd.unit=check.target systemd.show_status=no systemd.log_level=err systemd.gpt_auto=no" \
  </dev/null >"$t/log" 2>&1 || true
tr -d '\r' <"$t/log" | grep -aE '^(vm|web-unit): ' || { tail -30 "$t/log" >&2; fail "the machine did not start"; }
grep -aq '^vm: done' "$t/log" || fail "the machine did not come to its end"
! grep -aq '^vm: FAILED' "$t/log" || { cat "$t/log" >&2; fail "not as it should be"; }
[ "$(grep -ac '^vm: ok ' "$t/log")" = 8 ] || fail "not all were tried"
echo "web-unit-vm: ok"
