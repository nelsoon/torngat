# Helpers for the tests that boot the image with Secure Boot and use the API: a single node, set up
# with `torngatd init`. Sourced, not run; needs img, SSH_KEY and NAME (for the work directory) set,
# and `qemu_args` for more QEMU arguments.
#
# Secure Boot is on because `torngatd init` checks the boot event log (boot attestation), which it cannot
# do for a VM without it. The firmware trusts only CERT, the certificate the image is signed with
# (dev-signing.crt for a --dev image; required, image/keys is readable by root only). A caller that
# sets SECURE_BOOT_VARS to a variable store of its own does not need CERT.
#
# The administrator's key is made on this machine (admin_key, console.sh), in the work directory;
# the guest gets its fingerprint only. The API is TLS only, in two sides (#571): curl checks the
# operators' as platform.torngat and the customers' (/v1/orgs/... but system) as api.torngat (which
# --resolve sends to the forwards) against the cluster's CA, copied from the guest, and presents the
# key's certificate, which opens nothing at the customers'.
ssh_port=${SSH_PORT:-2222}
api_port=${API_PORT:-18080} platform_port=${PLATFORM_API_PORT:-18081}
here=$(cd "$(dirname "$0")" && pwd)
. "$here/console.sh"
work=$(mktemp -d "${TMPDIR:-/var/tmp}/torngat-$NAME.XXXXXX")
boot_pid= fwd_pid= ok=0
qemu_args=()
api_url=https://api.torngat:$api_port platform_url=https://platform.torngat:$platform_port
api_tls=(--cacert "$work/ca.pem" --cert "$work/admin.pem" --resolve "api.torngat:$api_port:127.0.0.1"
  --resolve "platform.torngat:$platform_port:127.0.0.1")

ssh_opts=(-i "$SSH_KEY" -p "$ssh_port" -o BatchMode=yes -o ConnectTimeout=3
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
guest() { ssh "${ssh_opts[@]}" root@127.0.0.1 "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() {
  local rc=$?
  set +e
  [ -n "$fwd_pid" ] && kill "$fwd_pid" 2>/dev/null
  kill "$(cat "$work/qemu.pid" 2>/dev/null)" 2>/dev/null
  [ -n "$boot_pid" ] && wait "$boot_pid" 2>/dev/null
  [ -z "$boot_pid" ] || no_ordering_cycle "$work/serial.log" || { ok=0 rc=1; }
  if [ "$ok" = 1 ]; then rm -rf "$work"; else echo "workdir kept: $work" >&2; fi
  exit "$rc"
}
trap cleanup EXIT

if (exec 3<>"/dev/tcp/127.0.0.1/$ssh_port") 2>/dev/null; then fail "port $ssh_port is in use"; fi

api() { # METHOD PATH [JSON]; prints the body, then the status code on its own line
  local m=$1 p=$2 url=$platform_url
  case $p in /v1/orgs/system/*) ;; /v1/orgs/*) url=$api_url ;; esac
  shift 2
  curl -s -m 10 -X "$m" -w '\n%{http_code}' \
    "${api_tls[@]}" ${1:+-H 'Content-Type: application/json' --data "$1"} "$url$p"
}
body() { printf '%s' "${1%$'\n'*}"; }
code() { printf '%s' "${1##*$'\n'}"; }
# Fails unless the request answers 200; prints the body.
call() { # METHOD PATH [JSON]
  local out
  out=$(api "$@")
  [ "$(code "$out")" = 200 ] || fail "$1 $2: $(body "$out")"
  body "$out"
}

until_true() { # WHAT SECONDS COMMAND...
  local what=$1 n=$2
  shift 2
  for _ in $(seq "$n"); do
    if "$@"; then return 0; fi
    sleep 1
  done
  fail "never: $what"
}

ssh_up() { guest true 2>/dev/null; }
# Starts the VM with Secure Boot (REUSE=1: again, on its disk as it is) and waits for SSH.
start_node() { # [REUSE]
  [ -z "$boot_pid" ] || no_ordering_cycle "$work/serial.log" # of the boot before, which QEMU writes over
  rm -f "$work/qemu.pid"
  if [ -z "${SECURE_BOOT_VARS:-}" ]; then
    [ -n "${CERT:-}" ] || fail "set CERT to the certificate the image is signed with (dev-signing.crt for a --dev image)"
    [ -r "$CERT" ] || fail "CERT: cannot read $CERT"
    only_trusts "$CERT" "$work/sb-vars.fd"
    export SECURE_BOOT_VARS=$work/sb-vars.fd # kept for the REUSE boots
  fi
  REUSE=${1:-} SERIAL="$work/serial.log" SSH_PORT=$ssh_port "$here/../boot.sh" "$img" "$work" -- \
    -pidfile "$work/qemu.pid" "${qemu_args[@]}" >>"$work/boot.log" 2>&1 &
  boot_pid=$!
  until_true "SSH" 300 ssh_up
}
# Forwards both sides of the API to this host (again, after the node rebooted) and waits for it.
open_forward() {
  if [ -n "$fwd_pid" ]; then
    kill "$fwd_pid" 2>/dev/null || true
    wait "$fwd_pid" 2>/dev/null || true
  fi
  ssh "${ssh_opts[@]}" -N -L "127.0.0.1:$api_port:127.0.0.1:8443" \
    -L "127.0.0.1:$platform_port:127.0.0.1:8081" -o ExitOnForwardFailure=yes root@127.0.0.1 \
    2>>"$work/forward.log" &
  fwd_pid=$!
  until_true "API" 120 api_up
}
# Boots the image, makes it a cluster of one (n1), and waits until the node is active.
boot_node() {
  echo "== boot"
  start_node
  local fp
  fp=$(admin_key "$work/admin.pem") || fail "making the administrator's key"
  guest torngatd init --roles controller,compute --allow-unsealed-root --name n1 --peer-address "$peer_address" --admin-key "$fp" >"$work/init.log" 2>&1 ||
    { tail -n 10 "$work/init.log" >&2; fail "torngatd init"; }
  guest systemctl start torngatd
  guest cat /var/lib/torngat/identity/ca.pem >"$work/ca.pem"
  open_forward
  node_active() { [ "$(jq -r .status.phase <<<"$(call GET /v1/platform/nodes/n1)")" = active ]; }
  until_true "node active" 60 node_active
}
# The project web of the platform's own organization (`system`), in which the tests make their
# instances, volumes and images, as an operator does with the administrator's key: a customer's
# organization needs a passkey, which no script here has (scripts/sign-in-check.sh does it).
make_project() {
  call POST "/v1/orgs/system/projects?project_id=web" '{"spec": {}}' >/dev/null
}
# A pool n1-data of DRIVER (lvm or zfs) on the disk with serial `data`; waits until it is ready.
make_pool() { # DRIVER
  echo "== pool ($1)"
  case $1 in
    lvm) guest vgcreate --yes data /dev/disk/by-id/virtio-data >/dev/null ;;
    # Exported: torngatd imports it itself, as after a reboot.
    zfs) guest "zpool create -o cachefile=none -O mountpoint=none data /dev/disk/by-id/virtio-data && zpool export data" ;;
    *) fail "DRIVER: lvm or zfs" ;;
  esac
  call POST "/v1/platform/storagePools?storage_pool_id=n1-data" \
    "{\"spec\": {\"node\": \"n1\", \"driver\": \"$1\", \"source\": \"data\"}}" >/dev/null
  pool_ready() { [ "$(call GET /v1/platform/storagePools/n1-data | jq -r .status.ready)" = true ]; }
  until_true "pool ready" 60 pool_ready
}
# The customers' side answers too: that an administrator's key does nothing there.
api_up() {
  [ "$(code "$(api GET /v1/platform/nodes/n1 2>/dev/null)")" = 200 ] &&
    [ "$(code "$(api GET /v1/orgs/acme/projects 2>/dev/null)")" = 403 ]
}
