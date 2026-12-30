#!/usr/bin/env bash
# Runs the program of the web interface's pages (torngatd web) under its unit file and looks at what the
# kernel holds it to: that it can take port 443 and no other (SocketBindAllow=, SocketBindDeny=, which
# systemd leaves out without a word but in its log where the kernel cannot hold them), that a connection
# outward ends it, that it reaches no local socket, no key but its own and writes nowhere.
#   web-unit.sh UNIT PROGRAM          as root, on systemd: the whole check, with the user of sysusers.d;
#                                     PROGRAM not in /home, /root or /tmp, which the unit hides
#   web-unit.sh --user UNIT PROGRAM   without root: a part, and it says what is left out
# It runs a copy under another name, with files of its own, and as root in a network of its own, so that port
# 443 is free there. It fails for what it cannot look at. Needs python3 and openssl, and as root ip, unshare
# and nsenter.
set -euo pipefail
user=()
if [ "${1:-}" = --user ]; then user=(--user); shift; fi
# The network of this process alone, which the unit is put into: what else runs on the machine may have port
# 443 (on GitHub's runners their proxy has it at times, on 127.0.0.2, and then no program gets it on all
# addresses). It has the machine's settings, as a new one starts with the kernel's.
if [ ${#user[@]} = 0 ] && [ "$(id -u)" = 0 ]; then
  if [ "${1:-}" != --in-own-network ]; then exec unshare --net -- "$BASH" "$0" --in-own-network "$@"; fi
  shift
  ip link set lo up mtu "$(nsenter -t 1 -n ip -o link show lo | sed 's/.* mtu \([0-9]*\) .*/\1/')"
  for k in core/somaxconn ipv4/ip_local_port_range ipv4/ip_unprivileged_port_start ipv4/tcp_fastopen; do
    nsenter -t 1 -n cat "/proc/sys/net/$k" >"/proc/sys/net/$k"
  done
fi
unit=$(realpath "${1:?UNIT}") program=$(realpath "${2:?PROGRAM}")
real=torngat-web name=torngat-web-check port=443
tmp=$(mktemp -d)
ctl() { systemctl "${user[@]}" "$@"; }
prop() { ctl show "$name" -p "$1" --value; }
log() { journalctl "${user[@]}" -u "$name" -n 30 --no-pager -o cat; }
fail() {
  echo "web-unit: $*" >&2
  log >&2 || true
  echo "web-unit: who has port $port:" >&2
  ss -Htanp "sport = :$port" >&2 || true
  ss -Htnp --bound-inactive "sport = :$port" >&2 || true
  exit 1
}
if [ ${#user[@]} = 0 ]; then
  [ "$(id -u)" = 0 ] || { echo "web-unit: needs root (or --user, for a part)" >&2; exit 1; }
  dir=/run/systemd/system own=/run/$name
else
  dir=${XDG_RUNTIME_DIR:?}/systemd/user own=$tmp/run port=18443
fi
drop=$dir/$name.service.d
end() {
  ctl stop "$name" 2>/dev/null || true
  [ -z "${listener:-}" ] || kill "$listener" 2>/dev/null || true
  rm -f "${dir:?}/$name.service" "${drop:?}/try.conf"
  rmdir "$drop" 2>/dev/null || true
  ctl daemon-reload || true
  rm -rf "${own:?}" "${tmp:?}"
}
trap end EXIT
mkdir -p "$dir" "$own"/etc/tls/{pages,api} "$own"/pages/{sign-in,application}/assets

# What the operator puts there, and pages.
printf '%s\n' SIGN_IN=https://signin.example.com APPLICATION=https://console.example.com \
  API=https://api.example.com:8446 >"$own/etc/names"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=check \
  -addext 'subjectAltName=DNS:signin.example.com,DNS:console.example.com' \
  -keyout "$own/etc/tls/pages/key.pem" -out "$own/etc/tls/pages/cert.pem" 2>/dev/null
echo 'the key of the API' >"$own/etc/tls/api/key.pem"
cp "${unit%/image/*}/web/sites.json" "$own/pages/sites.json"
echo "sign-in __API__" | tee "$own/pages/sign-in/sign-in.html" >"$own/pages/sign-in/sso.html"
echo "application __API__" >"$own/pages/application/index.html"
# Of the size of the application's script, the largest file of the pages.
head -c 400000 /dev/zero | tr '\0' a >"$own/pages/sign-in/assets/large-AAAAAAAA.js"
chmod -R a+rX "$own"
chmod 0640 "$own/etc/tls/pages/key.pem"
[ ${#user[@]} != 0 ] || chgrp "$real" "$own/etc/tls/pages/key.pem"

# A unit with a network of its own is one that nobody reaches. The line put in below would hide that.
if [ ${#user[@]} = 0 ] && grep -Ei '^\s*(PrivateNetwork|NetworkNamespacePath|JoinsNamespaceOf)\s*=' "$unit" |
  grep -Eivq '^\s*PrivateNetwork\s*=\s*(no|n|false|f|off|0)\s*$'; then
  fail "the unit is not in the machine's network"
fi
# The unit as it is but for the paths and the network; without root, also without what only root can set up
# (systemd would go on without some of it), and on another port, in the machine's network.
sed -e "s|/etc/torngat|$own/etc|g" -e "s|/usr/share/torngat/web|$own/pages|g" \
  -e "s|^ExecStart=/usr/bin/torngatd web\$|ExecStart=$program web --sites $own/etc --pages $own/pages|" "$unit" >"$tmp/unit"
if [ ${#user[@]} != 0 ]; then
  sed -i -E -e '/^(User|Group|PartOf|After|OOMScoreAdjust|CapabilityBoundingSet|AmbientCapabilities|SocketBind[A-Za-z]+|Private[A-Za-z]+|Protect[A-Za-z]+|ProcSubset|ReadOnlyPaths|InaccessiblePaths)=/d' \
    -e "s|^ExecStart=.*|& --listen 127.0.0.1:$port|" "$tmp/unit"
else
  sed -i "s|^\[Service\]\$|&\nNetworkNamespacePath=/proc/$$/ns/net|" "$tmp/unit"
fi
grep -q "^ExecStart=$program web --sites $own/etc --pages $own/pages" "$tmp/unit" || fail "the unit does not start the program"
install -m 0644 "$tmp/unit" "$dir/$name.service"

cat >"$tmp/get.py" <<'PY'
import http.client, socket, ssl, sys
port, ca = int(sys.argv[1]), sys.argv[2]
def get(name, path):
    tls = ssl.create_default_context(cafile=ca)
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=tls)
    c.sock = tls.wrap_socket(socket.create_connection(("127.0.0.1", port), 5), server_hostname=name)
    c.request("GET", path, headers={"Host": name})
    r = c.getresponse()
    return r.status, r.read().decode().strip(), r.headers["content-security-policy"]
status, body, policy = get("signin.example.com", "/")
if (status, body) != (200, "sign-in https://api.example.com:8446"): sys.exit(f"{status} {body}")
if "connect-src https://api.example.com:8446;" not in policy: sys.exit(policy)
status, body, _ = get("console.example.com", "/orgs/acme")
if (status, body) != (200, "application https://api.example.com:8446"): sys.exit(f"{status} {body}")
if get("signin.example.com", "/orgs/acme")[0] != 404: sys.exit("a page of the other name")
PY
answers() {
  for _ in $(seq 150); do
    python3 -I "$tmp/get.py" "$port" "$own/etc/tls/pages/cert.pem" 2>"$tmp/got" && return
    sleep 0.1
  done
  tail -3 "$tmp/got" >&2
  return 1
}

ctl daemon-reload
ctl start "$name"
answers || fail "it does not answer under its unit"
pid=$(prop MainPID)
status() { sed -n "s/^$1:[[:space:]]*//p" "/proc/$pid/status"; }
[ "$(status Seccomp)" = 2 ] || fail "no system-call filter"
[ "$(status NoNewPrivs)" = 1 ] || fail "it can get privileges"
[ "$(cat "/sys/fs/cgroup$(prop ControlGroup)/memory.max")" = 402653184 ] || fail "the kernel's memory limit is not 384 MiB"
# Its memory limit holds with about as many connections as it takes, each of a client that asks for the
# largest file with a head of 56 KB, which it refuses, or with one of 15 KB, then goes on sending and reads
# nothing: what waits in the kernel counts too. It ends one that does nothing for 10 s, or reads nothing for 30 s, so on a slow machine they are not all open at once.
began=$SECONDS
python3 -I - "$port" "$own/etc/tls/pages/cert.pem" <<'PY' || fail "it does not hold 1000 connections of clients that do not read"
import resource, select, socket, ssl, sys, time
resource.setrlimit(resource.RLIMIT_NOFILE, (4096, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
tls = ssl.create_default_context(cafile=sys.argv[2])
end, kept = time.monotonic() + 300, []
def still(what):
    gone = select.poll()
    for s in kept: gone.register(s, select.POLLRDHUP)
    print(f"web-unit: NOTE: of 1000 clients with {what}, {len(kept) - len(gone.poll(0))} are open at the end")
for i in range(2000):
    much = 56000 if i < 1000 else 15000
    if i == 1000:
        time.sleep(2)
        still("heads of 56 KB")
        while kept: kept.pop().close()
        time.sleep(1)
        opened = time.monotonic()
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.settimeout(5)
    s.connect(("127.0.0.1", int(sys.argv[1])))
    s = tls.wrap_socket(s, server_hostname="signin.example.com")
    try:
        s.sendall(b"GET /assets/large-AAAAAAAA.js HTTP/1.1\r\nHost: signin.example.com\r\nX: " + b"x" * much + b"\r\n\r\n")
        if much == 15000 and s.recv(12) != b"HTTP/1.1 200": sys.exit("another answer")
        s.setblocking(False)
        while True: s.send(b"x" * 16000)
    except ssl.SSLWantWriteError: pass
    except OSError:
        if much == 15000: raise
    kept.append(s)
    if time.monotonic() > end: sys.exit(f"five minutes are over, at client {i} of 2000")
took = time.monotonic() - opened
print(f"web-unit: NOTE: the second 1000 connections took {took:.0f} s to open" +
      (": over 30 s, so they were not all open at once, and the memory below is of fewer" if took > 30 else ""))
time.sleep(2)
still("heads of 15 KB")
PY
[ "$(prop MainPID)" = "$pid" ] || fail "1000 connections of clients that do not read end it: $(prop Result)"
echo "web-unit: NOTE: $(($(prop MemoryPeak) >> 20)) MiB of memory at most, with 1000 connections, twice, in $((SECONDS - began)) s"

if [ ${#user[@]} = 0 ]; then
  for c in CapInh CapPrm CapEff CapBnd CapAmb; do
    [ "$(status $c)" = 0000000000000400 ] || fail "$c is $(status $c), not CAP_NET_BIND_SERVICE alone"
  done
  [ "$(stat -c %U "/proc/$pid")" = "$real" ] || fail "it runs as another user"
  as() { setpriv --reuid "$(id -u "$real")" --regid "$(id -g "$real")" --clear-groups "$@"; }
  # The ports that a process of the running service gets, one that has its user and capability and is put
  # among its processes: its own is taken already, every other is refused. That the same are free for that
  # user outside of the service is the control.
  binds() { as --inh-caps +net_bind_service --ambient-caps +net_bind_service python3 -I -c "$script"; }
  cat >"$tmp/bind.py" <<'PY'
import errno, socket
for what, family, kind, port in [
    ("tcp4 443", socket.AF_INET, socket.SOCK_STREAM, 443),
    ("tcp4 8446", socket.AF_INET, socket.SOCK_STREAM, 8446),
    ("tcp6 8446", socket.AF_INET6, socket.SOCK_STREAM, 8446),
    ("tcp4 8443", socket.AF_INET, socket.SOCK_STREAM, 8443),
    ("tcp4 50443", socket.AF_INET, socket.SOCK_STREAM, 50443),
    ("udp4 8446", socket.AF_INET, socket.SOCK_DGRAM, 8446),
    ("udp6 50443", socket.AF_INET6, socket.SOCK_DGRAM, 50443),
]:
    s = socket.socket(family, kind)
    try:
        s.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", port))
        print(what, "free")
    except OSError as e:
        print(what, errno.errorcode[e.errno])
PY
  script=$(cat "$tmp/bind.py")
  got=$(binds | grep -v '^tcp4 443 ')
  ! grep -qv ' free$' <<<"$got" || fail "a port is not free outside of the service either: $(xargs <<<"$got")"
  procs=/sys/fs/cgroup$(prop ControlGroup)/cgroup.procs
  got=$(
    echo "$BASHPID" >"$procs"
    binds
  )
  want="tcp4 443 EADDRINUSE
tcp4 8446 EPERM
tcp6 8446 EPERM
tcp4 8443 EPERM
tcp4 50443 EPERM
udp4 8446 EPERM
udp6 50443 EPERM"
  [ "$got" = "$want" ] || fail "the ports that it gets are not 443 alone: $(xargs <<<"$got")"
  # Its own view of the files: where it may write, and the key of the API's name, which every user can read
  # here.
  inside() { nsenter -t "$pid" -m -- setpriv --reuid "$(id -u "$real")" --regid "$(id -g "$real")" --clear-groups "$@" 2>/dev/null || true; }
  got=$(inside find / \( -path /proc -o -path /sys \) -prune -o -type d -writable -print | sort | xargs)
  [ "$got" = /tmp ] || fail "it may write in: $got"
  [ -n "$(as cat "$own/etc/tls/api/key.pem")" ] || fail "the key of the API cannot be read (the control)"
  [ -n "$(inside cat "$own/etc/names")" ] || fail "cannot look at its files"
  [ -z "$(inside cat "$own/etc/tls/api/key.pem")" ] || fail "it reads the key of the API's name"
  [ -z "$(inside ls /var /run/torngat-controller | grep -v '^/')" ] || fail "it lists files of the node"
fi

kill -9 "$pid"
answers || fail "it does not come back when it is killed"
[ "$(prop NRestarts)" = 1 ] || fail "started again $(prop NRestarts) times"
ctl stop "$name"

# Another program under the same lines: what it may do with a socket. For a connection it is given one of
# this script, which takes it.
python3 -I - "$tmp/port" <<'PY' &
import os, socket, sys
s = socket.create_server(("127.0.0.1", 0))
with open(sys.argv[1] + ".new", "w") as f: f.write(str(s.getsockname()[1]))
os.rename(sys.argv[1] + ".new", sys.argv[1])
while True: s.accept()[0].sendall(b"taken")
PY
listener=$!
for _ in $(seq 100); do [ ! -s "$tmp/port" ] || break; sleep 0.1; done
to=$(cat "$tmp/port") || fail "no listener for the connections"
mkdir -p "$drop"
under() { # CODE: how the unit ended
  printf '%s\n' '[Service]' Restart=no ExecStart= "ExecStart=$(command -v python3) -I $own/try.py" >"$drop/try.conf"
  printf '%s\n' 'import socket' "$1" >"$own/try.py"
  chmod a+r "$own/try.py"
  ctl daemon-reload
  ctl start "$name"
  for _ in $(seq 100); do
    [ "$(prop ActiveState)" = active ] || break
    sleep 0.1
  done
  echo "$(prop Result) $(prop ExecMainStatus)"
  ctl reset-failed "$name" 2>/dev/null || true
}
got=$(under 'socket.socket(socket.AF_INET).close()')
[ "$got" = "success 0" ] || fail "another program does not run under its unit (the control): $got"
got=$(under 'socket.socket(socket.AF_INET).connect_ex(("127.0.0.1", '"$to"'))')
is_killed() { [ "$got" = "signal 31" ] || [ "$got" = "core-dump 31" ]; }
is_killed || fail "a connection outward does not end it: $got"
# io_uring makes sockets and connections with neither call: no filter sees them, so it has to go whole.
got=$(under 'import ctypes; ctypes.CDLL(None).getpid()')
[ "$got" = "success 0" ] || fail "a program cannot make a call by its number (the control): $got"
got=$(under 'import ctypes; ctypes.CDLL(None).syscall(425, 4, ctypes.create_string_buffer(120))')
is_killed || fail "it gets an io_uring: $got"
# TCP Fast Open makes a connection with no call to connect. Where the image's setting is not made, it goes.
got=$(under '
s = socket.socket()
try: s.sendto(b"x", socket.MSG_FASTOPEN, ("127.0.0.1", '"$to"'))
except OSError as e: raise SystemExit(7 if e.errno == 95 else 8)
raise SystemExit(9 if s.recv(5) == b"taken" else 10)')
if [ "$(($(cat /proc/sys/net/ipv4/tcp_fastopen) & 1))" = 0 ]; then
  [ "$got" = "exit-code 7" ] || fail "it makes a connection with TCP Fast Open: $got"
else
  echo "web-unit: NOTE: TCP Fast Open is on here (net.ipv4.tcp_fastopen), which the image turns off: $got"
fi
# A listener that asks for no port gets one of the range for connections outward, by chance:
# SocketBindDeny= does not see it. It cannot choose, and the API's are not among them.
read -r low high </proc/sys/net/ipv4/ip_local_port_range
got=$(under "
s = socket.socket()
s.listen()
raise SystemExit(7 if 8446 < $low <= s.getsockname()[1] <= $high else 8)")
[ "$got" = "exit-code 7" ] || fail "a listener without a port: $got"
got=$(under '
try: socket.socket(socket.AF_UNIX)
except OSError: raise SystemExit(7)')
[ "$got" = "exit-code 7" ] || fail "it gets a local socket: $got"

if [ ${#user[@]} != 0 ]; then
  echo "web-unit: a part holds. NOT looked at (needs root): the ports, capabilities, user, the file system"
else
  echo "web-unit: all checks passed"
fi
