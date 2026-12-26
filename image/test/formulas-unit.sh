#!/usr/bin/env bash
# Runs the formula program under its own unit file and looks at what the kernel holds it to.
#   formulas-unit.sh UNIT PROGRAM          as root, on systemd: the whole check, with the controller
#                                          program's unit beside UNIT and the users of sysusers.d;
#                                          PROGRAM not in /home, /root or /tmp, which the unit hides
#   formulas-unit.sh --user UNIT PROGRAM   without root: a part, and it says what is left out
# It runs a copy under another name, with a socket directory of its own: on a node the real one runs on.
# It fails for what it cannot look at. Needs python3, and nsenter as root.
set -euo pipefail
user=()
if [ "${1:-}" = --user ]; then user=(--user); shift; fi
unit=$(realpath "${1:?UNIT}") program=$(realpath "${2:?PROGRAM}")
name=torngat-formulas-check
tmp=$(mktemp -d)
ctl() { systemctl "${user[@]}" "$@"; }
prop() { ctl show "$name" -p "$1" --value; }
fail() {
  echo "formulas-unit: $*" >&2
  journalctl "${user[@]}" -u "$name" -n 20 --no-pager -o cat >&2 || true
  exit 1
}
if [ ${#user[@]} = 0 ]; then
  [ "$(id -u)" = 0 ] || { echo "formulas-unit: needs root (or --user, for a part)" >&2; exit 1; }
  dir=/run/systemd/system own=/run/$name
else
  dir=${XDG_RUNTIME_DIR:?}/systemd/user own=$tmp/run
fi
sock=$own/s
end() {
  ctl stop "$name" 2>/dev/null || true
  rm -f "${dir:?}/$name.service" "${dir:?}/$name.service.d/memory.conf"
  rmdir "$dir/$name.service.d" 2>/dev/null || true
  ctl daemon-reload || true
  rm -rf "${own:?}" "${tmp:?}"
}
trap end EXIT
mkdir -p "$dir"
# The unit as it is but for the paths of the program and of its directory; without root, also without
# what only root can set up (systemd would go on without some of it).
sed -e "s|/run/torngat-formulas\b|$own|g" -e "s|^ExecStart=/usr/bin/torngat-formulas |ExecStart=$program |" "$unit" >"$tmp/unit"
if [ ${#user[@]} != 0 ]; then
  install -d -m 2750 "$own"
  sed -i -E '/^(User|Group|PartOf|After|Before|OOMScoreAdjust|CapabilityBoundingSet|AmbientCapabilities|Private[A-Za-z]+|Protect[A-Za-z]+|ProcSubset|TemporaryFileSystem|BindPaths|ReadWritePaths|InaccessiblePaths)=/d' "$tmp/unit"
else
  # The directory as the controller program's unit makes it, by its very step.
  read -ra step < <(sed -n 's|^ExecStartPre=-+\(/usr/bin/install .* \)/run/torngat-formulas$|\1|p' "${unit%/*}/torngat-controller.service") || true
  [ ${#step[@]} != 0 ] || fail "the controller program's unit does not make the directory"
  "${step[@]}" "$own"
fi
grep -qx "ExecStart=$program $sock" "$tmp/unit" || fail "the unit does not start the program"
install -m 0644 "$tmp/unit" "$dir/$name.service"

ask() { # whether a true formula, a false one and one that fails are answered so
  python3 -I - "$sock" <<'PY'
import json, socket, struct, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(5)
s.connect(sys.argv[1])
f = s.makefile("rb")
def talk(m):
    b = json.dumps(m).encode()
    s.sendall(struct.pack(">I", len(b)) + b)
    return json.loads(f.read(struct.unpack(">I", f.read(4))[0]))
talk({"protocol": 1, "views": [], "implementation": "check"})
side = {"name": "a", "labels": {}, "spec": {"cidr": "", "kind": "", "provider_network": ""}}
a = talk({"id": 1, "op": "evaluate", "env": "limit/network/1",
          "input": {"resource": side, "old": side, "project": {"name": "p", "tags": {}}, "request": {"method": "create"}},
          "formulas": ["project.name == 'p'", "project.name == 'q'", "1 / 0 == 1"]})
sys.exit([r.get("value", r.get("failed")) for r in a["results"]] != [True, False, "arithmetic"] and str(a))
PY
}
answers() {
  for _ in $(seq 50); do
    ask 2>"$tmp/ask" && return
    sleep 0.1
  done
  tail -3 "$tmp/ask" >&2
  return 1
}

ctl daemon-reload
ctl start "$name"
answers || fail "it does not answer under its unit"
pid=$(prop MainPID)
status() { sed -n "s/^$1:[[:space:]]*//p" "/proc/$pid/status"; }
[ "$(status Seccomp)" = 2 ] || fail "no system-call filter"
[ "$(status NoNewPrivs)" = 1 ] || fail "it can get privileges"
[ "$(cat "/sys/fs/cgroup$(prop ControlGroup)/memory.max")" = 268435456 ] || fail "the kernel's memory limit is not 256 MiB"
if [ ${#user[@]} = 0 ]; then
  for c in CapInh CapPrm CapEff CapBnd CapAmb; do
    [ "$(status $c)" = 0000000000000000 ] || fail "$c is $(status $c)"
  done
  [ "$(stat -c %U "/proc/$pid")" = torngat-formulas ] || fail "it runs as another user"
  [ "$(stat -c '%U:%G %a' "$own")" = "torngat-formulas:torngat-tenant 2750" ] || fail "its directory is not for its caller alone"
  [ "$(stat -c '%G %a' "$sock")" = "torngat-tenant 660" ] || fail "its socket is not for its caller alone"
  # Its own view of the files, by number, as /etc is hidden there: where it may write, and what it lists.
  inside() {
    nsenter -t "$pid" -m -- setpriv --reuid "$(id -u torngat-formulas)" --regid "$(id -g torngat-formulas)" --clear-groups "$@" 2>/dev/null || true
  }
  got=$(inside find / \( -path /proc -o -path /sys \) -prune -o -type d -writable -print | sort | xargs)
  [ "$got" = "$own /tmp" ] || fail "it may write in: $got"
  [ -n "$(inside ls /usr)" ] || fail "cannot look at its files"
  got=$(inside ls /etc /var /run/torngat-controller | xargs)
  [ -z "$got" ] || fail "it lists files of the node: $got"
  # No socket at a path but its own: it would lead out of its network namespace, as the name resolver's
  # does. Every one of the host's network namespace is tried, those without a path too, and its own.
  # That the host reaches others is the control.
  reached=$tmp/reached.py
  cat >"$reached" <<'PY'
import socket, sys
reached = set()
for name in sys.stdin.read().split("\n"):
    for kind in socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET:
        s = socket.socket(socket.AF_UNIX, kind)
        s.settimeout(2)
        try:
            s.connect("\0" + name[1:] if name[:1] == "@" else name)
            reached.add(name)
        except OSError:
            pass
print(*sorted(reached), sep="\n")
PY
  known=$(awk 'NR > 1 && NF == 8 { print $8 }' /proc/net/unix | sort -u)
  [ -n "$(python3 -I "$reached" <<<"$known")" ] || fail "the host reaches no other socket: nothing to look at"
  got=$(nsenter -t "$pid" -m -n -- setpriv --reuid "$(id -u torngat-formulas)" --regid "$(id -g torngat-formulas)" --clear-groups \
    python3 -I -c "$(cat "$reached")" <<<"$known
$sock") || fail "cannot look for the sockets that it reaches"
  [ "$got" = "$sock" ] || fail "it reaches these sockets, not its own alone: $(xargs <<<"$got")"
  # The namespace of the running service, and a connection out of it to a listener that the host
  # itself reaches.
  [ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/1/ns/net)" ] || fail "it is in the host's network"
  python3 -I - "$pid" <<'PY' || fail "it has a network"
import socket, subprocess, sys
s = socket.create_server(("0.0.0.0", 0))
port = s.getsockname()[1]
socket.create_connection(("127.0.0.1", port), 2).close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
hosts = ["127.0.0.1"]
try:
    u.connect(("192.0.2.1", 9))  # no packet: which address of its own the host would use
    hosts.append(u.getsockname()[0])
except OSError:
    pass
inside = """
import socket, sys
names = [n for _, n in socket.if_nameindex()]
if names != ["lo"]: sys.exit(f"it has {names}")
for host in sys.argv[2:]:
    try: socket.create_connection((host, int(sys.argv[1])), 2)
    except OSError: continue
    sys.exit(f"it reaches {host}")
print("tried", *sys.argv[2:])
"""
r = subprocess.run(["nsenter", "-t", sys.argv[1], "-n", "python3", "-I", "-c", inside, str(port), *hosts], capture_output=True, text=True)
sys.exit(None if r.returncode == 0 and r.stdout.startswith("tried") else r.stderr or "cannot look")
PY
fi

kill -9 "$pid"
answers || fail "it does not come back when it is killed"
[ "$(prop NRestarts)" = 1 ] || fail "started again $(prop NRestarts) times"

# That the kernel's limit ends it and that it comes back, with the limit brought down for this check
# alone: no formula that is allowed gets it to 256 MiB.
mkdir -p "$dir/$name.service.d"
printf '[Service]\nMemoryMax=5M\n' >"$dir/$name.service.d/memory.conf"
ctl daemon-reload
ctl restart "$name"
for _ in $(seq 300); do
  ask 2>/dev/null || true
  [ "$(prop NRestarts)" = 0 ] || break
done
[ "$(prop NRestarts)" != 0 ] || fail "nothing ended it over its memory limit"
# The log can be behind.
for _ in $(seq 50); do
  log=$(journalctl "${user[@]}" -u "$name" -n 40 --no-pager -o cat)
  [[ $log != *"Failed with result 'oom-kill'"* ]] || break
  sleep 0.1
done
[[ $log == *"Failed with result 'oom-kill'"* ]] || fail "it was not the memory limit that ended it"
if [ ${#user[@]} != 0 ]; then
  echo "formulas-unit: a part holds. NOT looked at (needs root): network, capabilities, user, the socket's group, the file system"
else
  echo "formulas-unit: all checks passed"
fi
