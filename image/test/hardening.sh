#!/usr/bin/env bash
# Lab test of the node's hardening (#144 step 1, S1-8, S1-9b; docs/SECURITY-NOTES.md "the controller
# program", N7, N8, N9, N10): the agent's bound, system call filter and namespaces, the kernel's
# settings, that no process reads the controller program's memory with ptrace or /proc/<pid>/mem,
# which long-running processes hold the capabilities that would, the one path still open (N10, H8),
# and the agent's AppArmor profiles (profile, stacks, rootdev: a dev image).
#
#   NODE=ADDRESS SSH_KEY=KEY image/test/hardening.sh [SCENARIO...]   (no argument: all but reboot, wipe)
#   image/test/hardening.sh list
#
# Like host-update.sh it does not start a VM: it reaches a node that runs a built image (dev or
# release), is a member of the store (the controller program runs) and has been up past its boot
# check, over SSH as root. A line `ok: ...` is a check that passed, `NOTE: ...` information; the
# first failed check prints `FAIL: ...` and stops (exit status 1).
#
# NEVER PRINTS KEY MATERIAL: a file of the controller's is only ever opened (`: <file`) and the exit
# status read; nothing of its content reaches this script's output.
#
# Environment: NODE (required), SSH_PORT (default 22), SSH_KEY (required), BOOT_WAIT (seconds,
# scenario reboot, default 900). Scenario reboot writes a file in the node's /etc/sysctl.d, reboots
# the node and removes the file after: run it only against a test machine. Scenario wipe stops the
# controller's programs and starts them again: its API is away for some seconds. ZFS_DISK (scenario
# stacks, optional): a disk of the node by its /dev/disk/by-id path, its first 16 MiB zero (both
# refused otherwise), on which root makes a pool (the operator's part: the profile refuses the agent
# a write to a whole disk) that is imported, given a volume and exported under the zfs tools' stack;
# its start is written over.
set -euo pipefail
port=${SSH_PORT:-22}
wait_boot=${BOOT_WAIT:-900}
# The agent's bound (torngatd.service; lab-only default, the unit test holds the file to it).
agent_caps="CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SYS_RAWIO CAP_IPC_LOCK"
# Its groups: tss, the TPM's (/dev/tpmrm0 is tss:tss 0660), and no other.
agent_groups=tss
agent_filter="~@debug bpf process_vm_readv process_vm_writev fanotify_init open_tree move_mount fsopen fsconfig fsmount fspick mount_setattr"
ctl_dir=/var/lib/torngat-controller
ca_key=$ctl_dir/pki/ca.key
# W3: the same name as the image's hardening file, so that this one replaces it in the root (an
# operator's file in /etc wins over /usr's): only the initrd's copy can keep the scope at 3.
lab_sysctl=/etc/sysctl.d/99-torngat-hardening.conf

# One argument is a line for the node's shell (pipes, redirections, quotes of its own); several are
# one command and its arguments, each quoted once for that shell, so that `guest stat -c '%U %a' F`
# reaches stat as three arguments (ssh joins its arguments with spaces, unquoted).
guest() {
  local line=$1
  [ $# = 1 ] || line=$(printf '%q ' "$@")
  ssh -i "$SSH_KEY" -p "$port" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "root@$NODE" "$line"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
note() { echo "NOTE: $*"; }
# A command run on the node under the agent's bound, as root (what the agent can do): its
# capabilities, its groups (as_groups= before the call to run it in none), its system call filter
# and its namespaces, as torngatd.service sets them; as_profile= an AppArmor profile, as_props= more
# unit properties (as_probe below). ssh joins its arguments
# into one line for the node's shell: each is quoted once here, so that the bound and the command
# reach systemd-run whole.
as_agent() {
  guest "systemd-run --quiet --pipe --wait --collect -p $(printf %q "CapabilityBoundingSet=$agent_caps") \
    -p NoNewPrivileges=yes -p $(printf %q "SupplementaryGroups=${as_groups-$agent_groups}") \
    -p $(printf %q "SystemCallFilter=$agent_filter") -p SystemCallErrorNumber=EPERM \
    -p SystemCallArchitectures=native -p 'RestrictNamespaces=~user' \
    ${as_profile:+-p AppArmorProfile=$as_profile} ${as_props:-} -- /bin/sh -c $(printf %q "$1")"
}
# WHAT must be refused under the agent's bound, with the kernel's own answer MESSAGE (not a
# command that failed for another reason): refused WHAT MESSAGE COMMAND.
refused() {
  local out
  if out=$(as_agent "$3" 2>&1); then fail "the agent's bound $1"; fi
  [[ $out == *"$2"* ]] || fail "the agent's bound did not $1, but not for the expected reason ($2): $out"
}
ctl_pid() { guest systemctl show -P MainPID torngat-controller.service; }

# Before anything: the agent's TPM helper opens the TPM's device. Debian's tpm-udev makes it
# tss:tss 0660 and the agent is root without CAP_DAC_OVERRIDE: it opens it through group tss
# (SupplementaryGroups=tss), not as root. Without the group it is refused (the agent restarted in a
# loop on every node with a TPM until the group was added).
scenario_tpm() {
  local owner
  owner=$(guest 'stat -c "%U:%G %a" /dev/tpmrm0 2>/dev/null || echo none')
  note "/dev/tpmrm0: $owner"
  [ "$owner" = none ] && { note "no TPM on this node"; return; }
  as_agent ': </dev/tpmrm0' || fail "/dev/tpmrm0 cannot be opened under the agent's bound ($owner)"
  ok "the TPM opens under the agent's bound and groups"
  # Without the group: refused by the file's mode (the kernel's answer), not for another reason.
  [ "$owner" = "tss:tss 660" ] || { note "/dev/tpmrm0 is not tss:tss 0660 as the unit test assumes"; return; }
  as_groups='' refused "refuse /dev/tpmrm0 without group tss" "Permission denied" ': </dev/tpmrm0'
  ok "without group tss, the TPM is refused under the agent's bound (the group is what opens it)"
}

# As USER, in no other group, COMMAND (one line for a shell): as_user USER COMMAND. With as_pid= a
# process, in that process's own view of the files.
as_user() {
  guest "${as_pid:+nsenter -t $as_pid -m -- }setpriv --reuid $1 --regid $1 --clear-groups /bin/sh -c $(printf %q "$2")"
}
# The service NAME runs, as USER and in no other group than its own, with no capability, no new
# privileges, a system call filter and an IPC namespace of its own: runs_bounded NAME USER. Sets $pid and
# $uid; $host_ipc is the host's namespace.
runs_bounded() {
  local name=$1 user=$2 got
  pid=$(guest systemctl show -P MainPID "$name.service")
  [ "$pid" != 0 ] || fail "$name is not running"
  uid=$(guest id -u "$user")
  [ "$(guest "awk '/^Uid:/ { print \$2, \$3, \$4, \$5 }' /proc/$pid/status")" = "$uid $uid $uid $uid" ] ||
    fail "$name does not run as $user"
  got=$(guest "awk '/^Groups:/ { \$1 = \"\"; print }' /proc/$pid/status" | xargs)
  [ -z "$got" ] || [ "$got" = "$(guest id -g "$user")" ] || fail "$name is in other groups than its own: $got"
  [ "$(guest "awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/ && \$2 ~ /^0+\$/' /proc/$pid/status | wc -l")" = 5 ] ||
    fail "$name has a capability (not all five sets are there and empty)"
  guest "grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$pid/status && grep -q '^Seccomp:[[:space:]]*2' /proc/$pid/status" ||
    fail "$name runs without NoNewPrivs or without its system call filter"
  got=$(guest readlink "/proc/$pid/ns/ipc")
  [ -n "$got" ] && [ "$got" != "$host_ipc" ] || fail "$name is in the host's IPC namespace"
}
# S6-N1, S8-N1 (#144 S2-6e, S2-8c, S2-8d; #571): the five programs, on every kind of member: each runs as
# its own user, with no capability, no new privileges, its system call filter, an IPC namespace of
# its own and no shared memory of the host's; it writes in its own places only, and neither opens
# nor lists what the others keep. The scheduling program has no network. After scenario_unit set
# $services (whether the controller's services run here).
check_programs() {
  local ctl=$ctl_dir srv=/var/lib/torngat-controller-serve run=/run/torngat-controller
  local ten=/var/lib/torngat-controller-tenant plat=/var/lib/torngat-controller-platform
  local users="torngat-controller torngat-serving torngat-scheduling torngat-platform torngat-tenant"
  local host_ipc host_net name user pid uid got places d f owner want_ports
  host_ipc=$(guest readlink /proc/1/ns/ipc) && host_net=$(guest readlink /proc/1/ns/net) ||
    fail "cannot read the host's namespaces"
  # The lists are read on descriptor 3: ssh takes the standard input. The scheduling program is the
  # last one, $pid after the loop.
  while read -r name user places <&3; do
    runs_bounded "torngat-$name" "$user"
    # Where it may write, in its own view of the files (/tmp and /var/tmp are its private ones):
    # each place it needs is found (the control), and nothing else.
    got=$(as_pid=$pid as_user "$user" 'find / \( -path /proc -o -path /sys \) -prune -o -type d -writable -print 2>/dev/null; true')
    for d in /tmp /var/tmp $places; do
      grep -qx "$d" <<<"$got" || fail "torngat-$name: $d is not among the directories it may write in: $(xargs <<<"$got")"
      got=$(grep -vE "^$d(/|\$)" <<<"$got" || true)
    done
    [ -z "$got" ] || fail "torngat-$name may write in $(xargs <<<"$got")"
    for d in $ctl $srv $plat $ten; do
      [[ " $places " != *" $d "* ]] || continue
      got=$(guest "ls -l /proc/$pid/fd") || fail "cannot read the descriptors of torngat-$name"
      ! grep -q " $d/" <<<"$got" || fail "torngat-$name has a file of $d open"
    done
  done 3<<EOF
controller torngat-controller $ctl $run/serve $run/schedule $run/platform $run/tenant
controller-serve torngat-serving $srv $run/heard $run/console-platform $run/console
controller-platform torngat-platform $plat $run/uploads-platform
controller-tenant torngat-tenant $ten $run/uploads-tenant
controller-schedule torngat-scheduling
EOF
  # What a program keeps, by its modes alone (outside the units nothing hides it): its own user lists
  # the directory and opens the key (the controls; nothing of it is printed), the others do not.
  while read -r owner d f <&3; do
    [ "$(guest stat -c '%U:%G %a' "$d")" = "$owner:$owner 700" ] || fail "$d is not $owner:$owner 0700"
    as_user "$owner" "ls $d" >/dev/null || fail "$owner cannot list $d (the control)"
    # Only a member without the controller's services may lack the CA's key, the control endpoint's and the
    # customers' API's.
    if [ "$f" != "$plat/tls/platform-api.key" ] && [ "$services" = 0 ] && ! guest test -e "$f"; then
      note "no $f: a member without the controller's services (7443 does not listen)"
      f=
    else
      [ "$(guest stat -c '%F %U:%G %a' "$f")" = "regular file $owner:$owner 600" ] ||
        fail "$f is not a file of $owner:$owner 0600"
      as_user "$owner" ": <$f" || fail "$owner cannot open $f (the control)"
    fi
    for user in $users; do
      [ "$user" != "$owner" ] || continue
      ! as_user "$user" "ls $d" >/dev/null 2>&1 || fail "$user lists $d"
      [ -z "$f" ] || ! as_user "$user" ": <$f" 2>/dev/null || fail "$user opens $f"
    done
  done 3<<EOF
torngat-controller $ctl $ca_key
torngat-serving $srv $srv/tls/controller.key
torngat-platform $plat $plat/tls/platform-api.key
torngat-tenant $ten $ten/tls/api.key
EOF
  for f in tls/api.key tls/platform-api.key uploads; do
    ! guest test -e "$srv/$f" || fail "the serving program still has $f of the API (#571)"
  done
  # The scheduling program: a network namespace of its own, the loopback alone in it, nobody
  # listening.
  got=$(guest readlink "/proc/$pid/ns/net")
  [ -n "$got" ] && [ "$got" != "$host_net" ] || fail "torngat-controller-schedule is in the host's network namespace"
  [ "$(guest "awk -F: 'NR > 2 { print \$1 }' /proc/$pid/net/dev" | xargs)" = lo ] ||
    fail "torngat-controller-schedule sees another interface than the loopback"
  got=$(guest "nsenter -t $pid -n ss -Hltun") || fail "cannot read the listeners of torngat-controller-schedule"
  [ -z "$got" ] || fail "something listens in torngat-controller-schedule's network namespace: $got"
  # Its network namespace does not hold for a socket at a path: the name resolver's and the system bus.
  for d in /run/systemd/resolve /run/dbus; do
    as_user torngat-scheduling "ls $d" >/dev/null || fail "torngat-scheduling cannot list the host's $d (the control)"
    ! as_pid=$pid as_user torngat-scheduling "ls $d" >/dev/null 2>&1 || fail "torngat-controller-schedule sees $d"
  done
  # The customers' API's listener (the default port) is the customers' program's and its only one without a
  # web interface (#571), none on the loopback (#552); on a member without the controller's services nobody has them.
  got=$(guest "ss -Hltnp") || fail "cannot read the node's listeners"
  pid=$(guest systemctl show -P MainPID torngat-controller-tenant.service)
  owner=$(awk -v p="pid=$pid," 'index($0, p) { sub(/.*:/, "", $4); print $4 }' <<<"$got" | sort | xargs)
  # Where its operator wrote the names of a web interface, browsers' port too (8446, the default), on the
  # controller that leads and on no other. Which one leads is not seen from here: 8446 is allowed there,
  # not required, of the leader either.
  want_ports=$([ "$services" = 0 ] || echo 8443)
  [ "$owner" = "$want_ports" ] ||
    { [ "$services" = 1 ] && [ "$owner" = "8443 8446" ] && guest test -e /etc/torngat/names; } ||
    fail "torngat-controller-tenant listens on ports '$owner': $got"
  [ "$(awk '$4 ~ /:(8080|8443)$/' <<<"$got" | wc -l)" = "$services" ] || fail "another program has a port of the customers' API: $got"
  # The operators' API's two (the default ports) are the operators' program's, on every member, and its only
  # ones; what nodes reach is the serving program's, which has no other.
  pid=$(guest systemctl show -P MainPID torngat-controller-platform.service)
  owner=$(awk -v p="pid=$pid," 'index($0, p) { sub(/.*:/, "", $4); print $4 }' <<<"$got" | sort | xargs)
  [ "$owner" = "8081 8444" ] || fail "torngat-controller-platform listens on ports '$owner': $got"
  [ "$(awk '$4 ~ /:(8081|8444)$/' <<<"$got" | wc -l)" = 2 ] || fail "another program has a port of the operators' API: $got"
  pid=$(guest systemctl show -P MainPID torngat-controller-serve.service)
  owner=$(awk -v p="pid=$pid," 'index($0, p) { sub(/.*:/, "", $4); print $4 }' <<<"$got" | sort | xargs)
  [ "$owner" = "$([ "$services" = 0 ] || echo "7443 7444")" ] || fail "torngat-controller-serve listens on ports '$owner': $got"
  ok "the five programs: their users, no capability, IPC namespaces and writable places of their own, the others' keys and state refused; no network for the scheduling program; each side of the API its own program's listeners alone, and the nodes' the serving program's"
}

# The formula program (#561), where the extension has it, in each of its two units (UNIT; OTHER, #559):
# bounded as the four, and with no network, no file of the node but its socket's directory, the kernel's
# limit on its memory, and a socket that the customers' program alone reaches.
# image/test/formulas-unit.sh has it answer, be killed and come back.
check_formulas() { # UNIT OTHER
  local unit=$1 run=/run/$1 host_ipc host_net user pid uid gid got
  if [ "$(guest systemctl show -P LoadState $unit.service)" = not-found ]; then
    note "no $unit in this extension (built without --formulas)"
    return
  fi
  host_ipc=$(guest readlink /proc/1/ns/ipc) && host_net=$(guest readlink /proc/1/ns/net) ||
    fail "cannot read the host's namespaces"
  runs_bounded $unit $unit
  got=$(guest readlink "/proc/$pid/ns/net")
  [ -n "$got" ] && [ "$got" != "$host_net" ] || fail "$unit is in the host's network namespace"
  [ "$(guest "awk -F: 'NR > 2 { print \$1 }' /proc/$pid/net/dev" | xargs)" = lo ] ||
    fail "$unit sees another interface than the loopback"
  [ "$(guest "cat /sys/fs/cgroup\$(systemctl show -P ControlGroup $unit.service)/memory.max")" = 268435456 ] ||
    fail "the kernel's limit on the memory of $unit is not 256 MiB"
  [ "$(guest stat -c '%U:%G %a' $run)" = "$unit:torngat-tenant 2750" ] || fail "$run is not $unit:torngat-tenant 2750"
  [ "$(guest stat -c '%F %U:%G %a' $run/s)" = "socket $unit:torngat-tenant 660" ] ||
    fail "$run/s is not a socket of $unit:torngat-tenant 0660"
  as_user torngat-tenant "test -S $run/s" || fail "torngat-tenant does not reach $run/s (the control)"
  for user in torngat-controller torngat-serving torngat-scheduling torngat-platform "$2"; do
    guest id -u "$user" >/dev/null || fail "no user $user"
    ! as_user "$user" "test -e $run/s" || fail "$user reaches $run/s"
  done
  # In its own view of the files, by number: /etc is hidden there. Its directory and its private /tmp (the
  # control) are all that it may write in.
  gid=$(guest id -g $unit)
  got=$(guest "nsenter -t $pid -m -- setpriv --reuid $uid --regid $gid --clear-groups \
    find / \( -path /proc -o -path /sys \) -prune -o -type d -writable -print 2>/dev/null; true" | sort | xargs)
  [ "$got" = "$run /tmp" ] || fail "$unit may write in: $got"
  got=$(guest "nsenter -t $pid -m -- setpriv --reuid $uid --regid $gid --clear-groups \
    ls /etc /var /run 2>/dev/null; true")
  [ "$(xargs <<<"$got")" = "/run: systemd $unit" ] || fail "$unit lists files of the node: $(xargs <<<"$got")"
  ok "the formula program, $unit: its user, no capability, no network, no file of the node, 256 MiB, its socket for the customers' program alone"
}

# The program of the web interface's pages (#558): inactive where its operator wrote no names or the extension
# has no pages; else its user, the one capability, port 443 alone, and no key of another program.
# image/test/web-unit.sh tries the ports, a connection outward and a local socket.
check_web() {
  local pid uid gid got
  guest id -u torngat-web >/dev/null || fail "no user torngat-web"
  [ "$(guest sysctl -n net.ipv4.tcp_fastopen)" = 0 ] || fail "TCP Fast Open is on"
  if ! guest test -e /etc/torngat/names || ! guest test -e /usr/share/torngat/web/sites.json; then
    [ "$(guest systemctl show -P ActiveState torngat-web.service)" = inactive ] ||
      fail "torngat-web is not inactive without names or pages"
    note "torngat-web is inactive: no names of a web interface, or no pages in this extension"
    return
  fi
  pid=$(guest systemctl show -P MainPID torngat-web.service)
  [ "$pid" != 0 ] || fail "torngat-web is not running"
  uid=$(guest id -u torngat-web) && gid=$(guest id -g torngat-web)
  [ "$(guest "awk '/^Uid:/ { print \$2, \$3, \$4, \$5 }' /proc/$pid/status")" = "$uid $uid $uid $uid" ] ||
    fail "torngat-web does not run as its user"
  [ "$(guest "awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/ && \$2 == \"0000000000000400\"' /proc/$pid/status | wc -l")" = 5 ] ||
    fail "torngat-web has other capabilities than CAP_NET_BIND_SERVICE"
  got=$(guest "ss -Hltunp") || fail "cannot read the node's listeners"
  got=$(awk -v p="pid=$pid," 'index($0, p) { sub(/.*:/, "", $5); print $5 }' <<<"$got" | sort -u | xargs)
  [ "$got" = 443 ] || fail "torngat-web listens on ports '$got'"
  got=$(guest "nsenter -t $pid -m -- setpriv --reuid $uid --regid $gid --clear-groups \
    find / \( -path /proc -o -path /sys \) -prune -o -type d -writable -print 2>/dev/null; true" | sort | xargs)
  [ "$got" = /tmp ] || fail "torngat-web may write in: $got"
  for f in /etc/torngat/tls/api/key.pem /var/lib/torngat-controller-tenant/tls/api.key; do
    ! as_user torngat-web ": <$f" 2>/dev/null || fail "torngat-web opens $f"
  done
  ok "the program of the pages: its user, port 443 and its capability alone, no key of another program"
}

# N7: the agent's unit as shipped, and its process.
scenario_unit() {
  local got pid
  got=$(guest systemctl show -P CapabilityBoundingSet torngatd.service)
  [ "$(tr ' ' '\n' <<<"${got^^}" | sort | xargs)" = "$(tr ' ' '\n' <<<"$agent_caps" | sort | xargs)" ] ||
    fail "torngatd's bounding set is $got"
  for p in NoNewPrivileges=yes DevicePolicy=closed ProtectProc=invisible LimitCORE=0 ProtectKernelTunables=yes; do
    [ "$(guest systemctl show -P "${p%%=*}" torngatd.service)" = "${p#*=}" ] || fail "torngatd: not $p"
  done
  # Q160 a: kernel tunables read-only to it but the network's.
  got=$(guest systemctl show -P ReadWritePaths torngatd.service)
  [[ " $got " == *" /proc/sys/net "* ]] || fail "torngatd's writable paths are '$got', without /proc/sys/net"
  got=$(guest systemctl show -P SupplementaryGroups torngatd.service)
  [ "$got" = "$agent_groups" ] || fail "torngatd's groups are '$got', not $agent_groups"
  pid=$(guest systemctl show -P MainPID torngatd.service)
  [ "$pid" != 0 ] || fail "torngatd is not running"
  guest "grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$pid/status" || fail "torngatd has no NoNewPrivs"
  # N9: under its AppArmor profile, which the unit names.
  [ "$(guest systemctl show -P AppArmorProfile torngatd.service)" = torngat-agent ] ||
    fail "torngatd's unit does not name its AppArmor profile"
  [ "$(guest cat "/proc/$pid/attr/apparmor/current")" = "torngat-agent (enforce)" ] ||
    fail "torngatd does not run under torngat-agent in enforce mode"
  # In its view (the last mount of each path is the one seen), /proc/sys is read-only and
  # /proc/sys/net read-write.
  [[ $(guest "awk '\$5 == \"/proc/sys\" { v = \$6 } END { print v }' /proc/$pid/mountinfo") == ro* ]] ||
    fail "/proc/sys is not read-only for torngatd"
  [[ $(guest "awk '\$5 == \"/proc/sys/net\" { v = \$6 } END { print v }' /proc/$pid/mountinfo") == rw* ]] ||
    fail "/proc/sys/net is not writable for torngatd"
  # Its standard input is /dev/null, and it holds its socket once, listening.
  [ "$(guest readlink "/proc/$pid/fd/0")" = /dev/null ] || fail "torngatd's standard input is not /dev/null"
  # StandardInput=socket: the socket comes as standard input only, not also as LISTEN_FDS.
  ! guest "tr '\\0' '\\n' </proc/$pid/environ | grep -q '^LISTEN_FDS='" || fail "torngatd was given LISTEN_FDS"
  [ "$(guest stat -c '%U:%G %a' /run/torngat/agent.sock)" = "root:torngat-controller 660" ] ||
    fail "the agent's socket is not root:torngat-controller 0660"
  [ "$(guest stat -c '%U:%G %a' /run/torngat-meta)" = "root:torngat-meta 2750" ] ||
    fail "/run/torngat-meta is not root:torngat-meta 2750"
  # #144 S2-6d: the seam's directories, made by the controller unit's root steps, and its sockets,
  # bound by the controller program once its keys' side started: all on a controller, whose
  # serving program's control endpoint (port 7443, the unit's default) listens then; the serving
  # one alone on a member without the services (#144 S2-6e). (A controller that stood down listens
  # on 7443 too and binds none: not a node this scenario is for.)
  [ "$(guest stat -c '%U:%G %a' /run/torngat-controller)" = "root:root 755" ] ||
    fail "/run/torngat-controller is not root:root 0755"
  listens=$(guest "ss -Hltn 'sport = :7443'") || fail "cannot read the node's listening ports"
  if [ -n "$listens" ]; then services=1; else services=0; fi
  # The local channel's four directories (#571), each its server's, for its client's group.
  local owner
  while read -r d owner group <&3; do
    [ "$(guest stat -c '%U:%G %a' "/run/torngat-controller/$d")" = "$owner:$group 2750" ] ||
      fail "/run/torngat-controller/$d is not $owner:$group 2750"
    got=$(guest "stat -c '%F %U:%G %a' /run/torngat-controller/$d/*.sock 2>/dev/null; true")
    [ "$got" = "$([ "$services" = 0 ] || echo "socket $owner:$group 660")" ] ||
      fail "the sockets of /run/torngat-controller/$d: '$got'"
  done 3<<EOF
console-platform torngat-serving torngat-platform
console torngat-serving torngat-tenant
uploads-platform torngat-platform torngat-serving
uploads-tenant torngat-tenant torngat-serving
EOF
  for d in serve schedule platform tenant; do
    # Each of the group of the one user its socket admits (#144 S2-8c).
    case $d in
      serve) group=torngat-serving ;;
      schedule) group=torngat-scheduling ;;
      platform) group=torngat-platform ;;
      tenant) group=torngat-tenant ;;
    esac
    [ "$(guest stat -c '%U:%G %a' "/run/torngat-controller/$d")" = "torngat-controller:$group 2750" ] ||
      fail "/run/torngat-controller/$d is not torngat-controller:$group 2750"
    if guest test -S "/run/torngat-controller/$d/seam.sock"; then
      [ "$(guest stat -c '%U:%G %a' "/run/torngat-controller/$d/seam.sock")" = "torngat-controller:$group 660" ] ||
        fail "the seam's $d socket is not torngat-controller:$group 0660"
    elif [ "$services" = 1 ]; then
      fail "no seam socket in /run/torngat-controller/$d though the controller's services run (7443 listens)"
    elif [ "$d" = serve ] || [ "$d" = platform ]; then
      fail "no seam socket in /run/torngat-controller/$d: a member without the services has one too"
    else
      note "no seam socket in /run/torngat-controller/$d: a member without the controller's services (7443 does not listen)"
    fi
  done
  check_programs
  check_formulas torngat-formulas torngat-formulas-conditions
  check_formulas torngat-formulas-conditions torngat-formulas
  check_web
  # S8-N2 (#144 S2-8b): the liveness stream's directory, made by the serving unit's root step, and
  # its socket, on a controller only.
  [ "$(guest stat -c '%U:%G %a' /run/torngat-controller/heard)" = "torngat-serving:torngat-scheduling 2750" ] ||
    fail "/run/torngat-controller/heard is not torngat-serving:torngat-scheduling 2750"
  if [ "$services" = 1 ]; then
    [ "$(guest stat -c '%F %U:%G %a' /run/torngat-controller/heard/heard.sock)" = "socket torngat-serving:torngat-scheduling 660" ] ||
      fail "the liveness socket is not a socket of torngat-serving:torngat-scheduling 0660"
  else
    ! guest test -e /run/torngat-controller/heard/heard.sock ||
      fail "a liveness socket on a member without the controller's services"
  fi
  # Q67 a, Q71 a: its system call filter, a deny list with the debugging calls, bpf, fanotify and
  # the new mount calls, applied; a refused call answers EPERM (systemd shows it as a name or as
  # its number, 1); native calls only.
  got=$(guest systemctl show -P SystemCallFilter torngatd.service)
  [[ $got == "~"* ]] || fail "torngatd's system call filter is not a deny list: $got"
  for c in bpf ptrace perf_event_open process_vm_readv pidfd_getfd fanotify_init open_tree move_mount \
    fsopen fsconfig fsmount fspick mount_setattr; do
    [[ " ${got#\~} " == *" $c "* ]] || fail "torngatd's system call filter lets $c through"
  done
  got=$(guest systemctl show -P SystemCallErrorNumber torngatd.service)
  [ "$got" = EPERM ] || [ "$got" = 1 ] || fail "torngatd's refused calls answer '$got', not EPERM"
  got=$(guest systemctl show -P SystemCallArchitectures torngatd.service)
  [ "$got" = native ] || fail "torngatd's system call architectures are '$got', not native"
  # Q71 a: the namespaces it may make (systemd lists those allowed): no user namespace, and
  # network and mount namespaces still (ip netns).
  got=$(guest systemctl show -P RestrictNamespaces torngatd.service)
  [[ " $got " != *" user "* && " $got " == *" net "* && " $got " == *" mnt "* ]] ||
    fail "torngatd's namespaces are '$got': not without user, or without net and mnt"
  guest "grep -q '^Seccomp:[[:space:]]*2' /proc/$pid/status" || fail "torngatd runs without its system call filter"
  # Its device classes: each exists when the unit starts (a class missing then stays refused until
  # the next start). zvol only with ZFS, virtblk only on a machine with virtio disks, sd only on one
  # with SCSI, SATA or SAS disks (virtio-scsi included): each is registered by its driver, loaded
  # only for such a disk. A class whose driver is loaded and that is still missing fails.
  local cls missing=
  for cls in $(guest "sed -n 's/^DeviceAllow=block-\\([a-z-]*\\) .*/\\1/p' /usr/lib/systemd/system/torngatd.service"); do
    guest "grep -qE '^ *[0-9]+ $cls\$' /proc/devices" && continue
    case $cls in
      zvol) guest 'test -e /sys/module/zfs' || { note "no ZFS on this node: block-zvol absent"; continue; } ;;
      virtblk) guest 'test -e /sys/module/virtio_blk' || { note "no virtio disks: block-virtblk absent"; continue; } ;;
      sd) guest 'test -e /sys/module/sd_mod' || { note "no SCSI or SATA disks: block-sd absent"; continue; } ;;
    esac
    missing+="$cls "
  done
  [ -z "$missing" ] || fail "device classes of torngatd.service not in /proc/devices: $missing"
  # The instances' state: under /var/lib/private, root's alone (0700), the only barrier to their
  # console logs (mode 0606) for other users (SECURITY-NOTES, the instances' state).
  [ "$(guest stat -c '%U:%G %a' /var/lib/private)" = "root:root 700" ] ||
    fail "/var/lib/private is not root:root 0700"
  ok "the agent's unit and process: the bound, no new privileges, the filter, its devices, its socket"
}

# Q71 a: no user namespace under the agent's bound, though root makes one without it. Q67 a,
# Q68 a, Q71 a: under the bound, bpf(), perf_event_open(), pidfd_getfd(), process_vm_readv(),
# fanotify_init() and open_tree() fail with EPERM (1) and the process lives, though it keeps
# CAP_SYS_ADMIN. Without the filter, as root, the same calls (all arguments 0) succeed or fail on
# their arguments, never with EPERM: so the check fails if the filter is not there. The call's
# answer is printed: "ok" or its errno. x86-64 numbers only.
scenario_syscalls() {
  local c n out
  guest 'unshare -U true' || fail "root cannot make a user namespace without the bound (the control does not hold)"
  refused "refuse a user namespace" "Operation not permitted" "unshare -U true"
  ok "no user namespace under the agent's bound (unshare -U refused)"
  [ "$(guest uname -m)" = x86_64 ] || { note "SKIPPED syscalls: the node is not x86_64 (the call numbers are x86-64's)"; return; }
  guest 'command -v perl' >/dev/null || fail "no perl on the node: the system call checks need it"
  for c in bpf:321 perf_event_open:298 pidfd_getfd:438 process_vm_readv:310 fanotify_init:300 open_tree:428; do
    n=${c#*:}
    local call="perl -e '\$r = syscall($n, 0, 0, 0, 0, 0, 0); print \$r == -1 ? \$! + 0 : q(ok)'"
    out=$(guest "$call" 2>&1)
    [[ $out == ok || ($out =~ ^[0-9]+$ && $out != 1) ]] ||
      fail "${c%%:*} without the filter: '$out', not success or an error other than EPERM (the control does not hold)"
    out=$(as_agent "$call" 2>&1) || fail "${c%%:*} under the agent's bound: the process did not live ($out)"
    [ "$out" = 1 ] || fail "${c%%:*} is not refused with EPERM under the agent's bound: '$out'"
  done
  ok "bpf(), perf_event_open(), pidfd_getfd(), process_vm_readv(), fanotify_init() and open_tree() fail with EPERM under the agent's bound"
}

# N7: the kernel's settings, the masks; and Yama's scope cannot be lowered.
scenario_kernel() {
  local want
  for want in kernel.yama.ptrace_scope=3 'kernel.core_pattern=|/bin/false' fs.suid_dumpable=0 \
    kernel.kptr_restrict=2 kernel.dmesg_restrict=1 kernel.perf_event_paranoid=3 \
    kernel.unprivileged_bpf_disabled=1 kernel.kexec_load_disabled=1; do
    [ "$(guest sysctl -n "${want%%=*}")" = "${want#*=}" ] || fail "${want%%=*} is not ${want#*=}"
  done
  ! guest sysctl -q -w kernel.yama.ptrace_scope=1 2>/dev/null || fail "the ptrace scope was lowered"
  [ "$(guest sysctl -n kernel.yama.ptrace_scope)" = 3 ] || fail "the ptrace scope changed"
  guest "grep -q '\\[confidentiality\\]' /sys/kernel/security/lockdown" || fail "not locked down, confidentiality"
  ! guest ': </proc/kcore' 2>/dev/null || fail "/proc/kcore opens"
  [ "$(guest 'wc -l </proc/swaps')" = 1 ] || fail "a swap is on"
  for m in sys-kernel-debug.mount sys-kernel-tracing.mount; do
    [ "$(guest systemctl is-enabled "$m" 2>/dev/null || true)" = masked ] || fail "$m is not masked"
  done
  # Set in the initrd: systemd-sysctl finished there, before the switch to the root.
  guest "journalctl -b -o cat | awk '/Switching root/ {exit} /systemd-sysctl/ {f = 1} END {exit !f}'" ||
    fail "systemd-sysctl did not run in the initrd (no journal of it before the switch to the root)"
  ok "the kernel: Yama 3 and not lowered, lockdown confidentiality, the sysctls, no swap, the masks"
}

# N7, H7: root cannot ptrace the controller program or open its memory, nor (under the agent's bound)
# open or change its files.
scenario_memory() {
  local pid
  pid=$(ctl_pid)
  [ -n "$pid" ] && [ "$pid" != 0 ] || fail "the controller program is not running (a member of the store is needed)"
  # Not dumpable: the kernel gives its /proc files to root, not to its user.
  [ "$(guest stat -c %U "/proc/$pid/environ")" = root ] || fail "the controller program is dumpable"
  ! guest ": </proc/$pid/mem" 2>/dev/null || fail "root opens the controller program's memory"
  if guest command -v strace >/dev/null; then
    # Refused by the kernel: strace ends at once, status 1, with the kernel's answer. One that
    # attached runs until timeout ends it (124): a failure, as is any other status.
    local out st=0
    out=$(guest "timeout 5 strace -p $pid -e trace=none 2>&1") || st=$?
    [ "$st" != 124 ] || fail "root attaches strace to the controller program (it ran until the timeout)"
    [ "$st" = 1 ] && [[ $out == *"Operation not permitted"* || $out == *PTRACE_SEIZE* ]] ||
      fail "strace -p: status $st, not refused by the kernel: $out"
  else
    note "no strace on the node: the ptrace check is the /proc/<pid>/mem one"
  fi
  # A control: the bound runs a command, and opens a file root may read without CAP_DAC_OVERRIDE.
  as_agent ': </etc/os-release' || fail "a command under the agent's bound does not run (the checks below would prove nothing)"
  refused "open $ca_key" "Permission denied" ": <$ca_key"
  # Real operands, and a change to nothing if it ever passed: the owner and mode it already has.
  refused "chown $ctl_dir" "Operation not permitted" "chown --reference=$ctl_dir $ctl_dir"
  refused "chmod $ctl_dir" "Operation not permitted" "chmod --reference=$ctl_dir $ctl_dir"
  refused "list $ctl_dir" "Permission denied" "ls $ctl_dir"
  ok "root cannot ptrace the controller program or open its memory; the agent's bound neither opens nor changes its files"
}

# N8: which long-running processes hold a capability that reads another's memory or files.
# Skipped: kernel threads (PPid 2), root logins (user.slice, limit 3), the shell this check runs in
# (the image has no pam_systemd, so its SSH session stays in ssh.service; another login there is
# reported), processes that end while read. The list (lab-only default), each with its reason in
# SECURITY-NOTES N8. Real paths: /proc/PID/exe never names a link.
allowed_exe=" /usr/lib/systemd/systemd /usr/lib/systemd/systemd-journald /usr/lib/systemd/systemd-udevd
  /usr/bin/udevadm /usr/lib/systemd/systemd-logind /usr/sbin/sshd /usr/lib/openssh/sshd-session
  /usr/sbin/agetty /usr/lib/openvswitch-switch/ovs-vswitchd /usr/sbin/ovsdb-server
  /usr/sbin/dmeventd /usr/sbin/mdadm /usr/sbin/zed "
allowed_exe=${allowed_exe//$'\n'/ } # the match below wants a space on both sides of each name
# A process the system manager forked and has not yet made the program it starts: its exe is
# systemd-executor for an instant. One still that a second later is not tolerated.
executor=/usr/lib/systemd/systemd-executor
scenario_inventory() {
  local out
  local state
  state=$(guest systemctl show -P ActiveState torngat-boot-check.service)
  [ "$state" != activating ] || fail "the boot check is still running: wait for it"
  # The check only runs in a trial boot (boot-complete.target, which requires it, is only started
  # then): trial-boot (image/mkosi.extra/usr/lib/torngat/trial-boot) exits 0 in one. There it must
  # have passed (it stays active once it has): a failed or never-run check is not a node to count on.
  # Outside one it must be inactive and never started (no start, so no failed or timed out run).
  # Exit 1 is "not a trial boot"; any other failure (ssh's 255, trial-boot's 2) is not an answer.
  local rc
  guest /usr/lib/torngat/trial-boot && rc=0 || rc=$?
  case $rc in 0 | 1) ;; *) fail "cannot tell whether this is a trial boot (exit $rc)" ;; esac
  if [ "$rc" = 0 ]; then
    [ "$state" = active ] || fail "the boot check is $state, not active (passed), in a trial boot"
  else
    [ "$state" = inactive ] || fail "the boot check is $state, not inactive, outside a trial boot"
    [ "$(guest systemctl show -P InactiveExitTimestampMonotonic torngat-boot-check.service)" = 0 ] ||
      fail "the boot check ran outside a trial boot, which only a trial boot starts"
  fi
  # CAP_DAC_OVERRIDE 1, CAP_DAC_READ_SEARCH 2, CAP_SYS_MODULE 16, CAP_SYS_PTRACE 19.
  out=$(guest 'for s in /proc/[0-9]*/status; do
      p=${s%/status}; p=${p#/proc/}
      [ "$p" != "$$" ] || continue
      st=$(cat "$s" 2>/dev/null) || continue
      [ "$(sed -n "s/^PPid:[[:space:]]*//p" <<<"$st")" != 2 ] && [ "$p" != 2 ] || continue
      grep -q "/user.slice/" "/proc/$p/cgroup" 2>/dev/null && continue
      eff=$(sed -n "s/^CapEff:[[:space:]]*//p" <<<"$st")
      [ -n "$eff" ] || continue
      (( (16#$eff & ((1<<1)|(1<<2)|(1<<16)|(1<<19))) != 0 )) || continue
      echo "$p $(readlink "/proc/$p/exe" 2>/dev/null) $eff"
    done')
  local bad=
  while read -r pid exe eff; do
    [ -n "$pid" ] || continue
    [ "$pid" = 1 ] && continue
    if [ "$exe" = "$executor" ]; then
      sleep 1
      [ "$(guest readlink "/proc/$pid/exe" 2>/dev/null || true)" != "$executor" ] && continue
    fi
    [[ $allowed_exe == *" $exe "* ]] || bad+="$pid $exe $eff; "
  done <<<"$out"
  [ -z "$bad" ] || fail "processes with one of the four capabilities, not on the list: $bad"
  ok "N8: only the listed processes hold CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_SYS_MODULE or CAP_SYS_PTRACE"
}

# N10, H8: the path still open. The agent can ask the system manager to run a command as any user,
# the controller's included. Recorded as open: the day this is refused, turn the test around on
# purpose (and N10 changes). Only the exit status of an open is read: the key is never printed.
scenario_path() {
  local out
  # The command says which user ran it, then opens the key (its exit status only).
  if out=$(as_agent "systemd-run --quiet --pipe --wait --collect -p User=torngat-controller -- /bin/sh -c 'id -un; : <$ca_key'" 2>&1); then
    [ "$out" = torngat-controller ] || fail "N10 (H8): the command did not run as torngat-controller: $out"
    ok "N10 (H8): the path through the system manager is still open, as SECURITY-NOTES states"
  else
    fail "N10 (H8): the path through the system manager is closed ($out): turn this test around and change N10"
  fi
}

# The agent's AppArmor profiles (#144 step 1, S1-9b, docs/SECURITY-NOTES.md N9, N10). These need a dev
# image: its probe profile (torngat-agent-probe: the agent's rules, and any program of /usr runs under
# them) runs a shell command under the agent's rules; on a release image they say so and stop.
# Every refusal comes after a control that succeeds in the same context, and is read from its exit
# status and the kernel's message: no file's content is printed. A write the profile should refuse
# opens the file for appending and writes nothing, so that a profile that let it through changes
# nothing (a file it made is removed).
probe=/usr/lib/torngat/apparmor-dev.d/torngat-agent-probe
# A command under the agent's bound and the probe profile (PROPS: more unit properties, -p each).
as_probe() { as_profile=torngat-agent-probe as_agent "$1"; }
has_probe() {
  guest "test -e $probe" && guest "grep -qx 'torngat-agent-probe (enforce)' /sys/kernel/security/apparmor/profiles" && return
  note "SKIPPED: not a dev image (no probe profile loaded): the profile scenarios need one"
  return 1
}
# probe_refuses WHAT MESSAGE CONTROL COMMAND: CONTROL succeeds under the probe, COMMAND fails with
# MESSAGE (any case) in its output.
probe_refuses() {
  local out
  out=$(as_probe "$3" 2>&1) || fail "$1: the control fails under the probe ($3): $out"
  if out=$(as_probe "$4" 2>&1); then fail "the agent's profile does not $1"; fi
  [[ ${out,,} == *"${2,,}"* ]] || fail "the agent's profile did not $1, but not for the expected reason ($2): $out"
}
# only_the_profile_refuses WHAT COMMAND: COMMAND succeeds under the agent's bound without the
# profile, and fails under the probe: the profile is what refuses it (whatever words the program
# uses for the kernel's EACCES; mount(8) says "write-protected" for a remount).
only_the_profile_refuses() {
  local out
  out=$(as_agent "$2" 2>&1) || fail "$1: the control (without the profile) fails: $out"
  if as_probe "$2" >/dev/null 2>&1; then fail "the agent's profile does not $1"; fi
}
# The node's command line that runs COMMAND under LABEL (aa-exec), as root in group tss: as_label
# LABEL COMMAND (COMMAND: words, no shell).
as_label() {
  printf 'systemd-run --quiet --wait --pipe --collect -p SupplementaryGroups=tss -- aa-exec -p %q -- %s' "$1" "$2"
}
# The label of a program started by the probe's shell (so through the probe's exec rules), read from
# a root shell (a confined process cannot read another's label): label PROGRAM ARGS...
label() {
  local unit=l0-label-$RANDOM
  guest "systemd-run --quiet --collect --unit=$unit -p NoNewPrivileges=yes -p AppArmorProfile=torngat-agent-probe \
    -- /bin/sh -c $(printf %q "exec $*")" >/dev/null
  sleep 1
  guest "cat /proc/\$(systemctl show -P MainPID $unit)/attr/apparmor/current; systemctl stop $unit" 2>/dev/null || true
}

# N9: AppArmor on, the six in enforce, the agent and its children under them; what the agent's rules
# refuse (the spec's H0, H4).
scenario_profile() {
  local got pid p f
  [ "$(guest cat /sys/module/apparmor/parameters/enabled)" = Y ] || fail "AppArmor is not enabled"
  got=$(guest cat /sys/kernel/security/apparmor/profiles)
  for p in torngat-agent torngat-agent-lvm torngat-agent-cryptsetup torngat-agent-zfs torngat-agent-ip torngat-agent-nft; do
    grep -qxF "$p (enforce)" <<<"$got" || fail "$p is not loaded in enforce mode: $got"
  done
  pid=$(guest systemctl show -P MainPID torngatd.service)
  [ "$(guest cat "/proc/$pid/attr/apparmor/current")" = "torngat-agent (enforce)" ] || fail "torngatd is not under its profile"
  ok "AppArmor on, the six profiles in enforce mode, torngatd under torngat-agent"
  has_probe || return 0
  got=$(label /usr/sbin/ip monitor)
  [[ $got == *torngat-agent-ip* && $got == *torngat-agent-probe* && $got == *"//&"* ]] ||
    fail "ip started by the probe is not stacked: $got"
  ok "a child the agent's rules run is stacked with its tool's profile ($got)"

  # The controller's directory: its CA key, a link, a symbolic link, a directory in it, its rename.
  if guest "test -e $ca_key"; then
    probe_refuses "refuse the controller's CA key" "Permission denied" ': </var/lib/torngat/node.json' ": <$ca_key"
    probe_refuses "refuse a link into the controller's directory" "Permission denied" \
      'ln /var/lib/torngat/node.json /var/lib/torngat/.l0-link && rm /var/lib/torngat/.l0-link' \
      "ln /var/lib/torngat/node.json $ctl_dir/.l0-link"
    probe_refuses "refuse a symbolic link in the controller's directory" "Permission denied" \
      'ln -s x /var/lib/torngat/.l0-sym && rm /var/lib/torngat/.l0-sym' "ln -s x $ctl_dir/.l0-sym"
    probe_refuses "refuse a directory in the controller's directory" "Permission denied" \
      'mkdir /var/lib/torngat/.l0-dir && rmdir /var/lib/torngat/.l0-dir' "mkdir $ctl_dir/.l0-dir"
    probe_refuses "refuse a rename of the controller's directory" "Permission denied" \
      'mkdir /var/lib/torngat/.l0-a && mv /var/lib/torngat/.l0-a /var/lib/torngat/.l0-b && rmdir /var/lib/torngat/.l0-b' \
      "mv $ctl_dir /var/lib/.l0-ctl || exit 1; mv /var/lib/.l0-ctl $ctl_dir; exit 0"
  else
    probe_refuses "refuse making the controller's directory" "Permission denied" \
      'mkdir /var/lib/torngat/.l0-dir && rmdir /var/lib/torngat/.l0-dir' "mkdir $ctl_dir"
    probe_refuses "refuse a symbolic link at the controller's directory" "Permission denied" \
      'ln -s x /var/lib/torngat/.l0-sym && rm /var/lib/torngat/.l0-sym' "ln -s /var/lib/torngat $ctl_dir"
  fi
  # A rename of /var/lib (put back at once if the profile let it through, and the test fails).
  probe_refuses "refuse a rename of /var/lib" "Permission denied" \
    'mkdir /var/lib/torngat/.l0-a && mv /var/lib/torngat/.l0-a /var/lib/torngat/.l0-b && rmdir /var/lib/torngat/.l0-b' \
    'mv /var/lib /var/.l0-lib || exit 1; mv /var/.l0-lib /var/lib; exit 0'
  ok "the controller's directory: its key, links, a directory, its rename and /var/lib's are refused"

  # The node's password hashes and an SSH host key (Q222 a): opened, never read out.
  probe_refuses "refuse /etc/shadow" "Permission denied" ': </etc/passwd' ': </etc/shadow'
  f=$(guest 'ls /etc/ssh/ssh_host_*_key 2>/dev/null | head -1')
  [ -n "$f" ] || fail "the node has no SSH host key"
  probe_refuses "refuse the SSH host key $f" "Permission denied" ': </etc/ssh/sshd_config' ": <$f"
  ok "the password hashes and the SSH host keys are refused, /etc/passwd and sshd_config read"

  # Writes where root programs read. The controls: LVM's metadata copies, the agent's /run/torngat.
  for f in /etc/ld.so.preload /etc/systemd/system/l0.conf; do
    probe_refuses "refuse a write to $f" "Permission denied" \
      ': >>/etc/lvm/archive/.l0 && rm /etc/lvm/archive/.l0' "test -e $f || n=1; : >>$f; r=\$?; [ -z \"\$n\" ] || rm -f $f; exit \$r"
  done
  for f in /run/systemd/system/l0.conf /run/torngat/root-unlock; do
    probe_refuses "refuse a write to $f" "Permission denied" \
      ': >>/run/torngat/.l0 && rm /run/torngat/.l0' "test -e $f || n=1; : >>$f; r=\$?; [ -z \"\$n\" ] || rm -f $f; exit \$r"
  done
  # A kernel setting under /sys: the first of these the kernel has (uevent_helper only with
  # CONFIG_UEVENT_HELPER, which Debian's 6.12 has not).
  f=$(guest 'for f in /sys/kernel/uevent_helper /sys/kernel/mm/transparent_hugepage/enabled /sys/kernel/mm/ksm/run; do
    [ -e $f ] && { echo $f; break; }; done')
  [ -n "$f" ] || fail "none of the /sys files to write is there"
  probe_refuses "refuse a write to $f" "Permission denied" ": <$f" ": >>$f"
  # The control: a key the agent writes (Q170 a), written with the value it has.
  local key=/proc/sys/net/ipv4/ip_unprivileged_port_start
  for f in /proc/sys/kernel/core_pattern /proc/sys/net/ipv4/conf/all/route_localnet /proc/sys/net/core/bpf_jit_harden; do
    probe_refuses "refuse a write to $f" "Permission denied" "v=\$(cat $key) && echo \$v >$key" ": >>$f"
  done
  ok "writes to /etc, /run/systemd, the root's unlock record, /sys and /proc/sys (but the agent's keys) are refused"

  # Mounts: the profile refuses them, not the system call filter (mount(2), not the new calls).
  local root_mount=/
  ! guest 'mountpoint -q /etc' || root_mount=/etc
  only_the_profile_refuses "refuse a remount of $root_mount read-write" \
    "LIBMOUNT_FORCE_MOUNT2=always mount -o remount,rw $root_mount"
  only_the_profile_refuses "refuse a new sysfs" \
    'mkdir -p /run/torngat/.l0m && { LIBMOUNT_FORCE_MOUNT2=always mount -t sysfs l0 /run/torngat/.l0m; r=$?; umount /run/torngat/.l0m 2>/dev/null; rmdir /run/torngat/.l0m; exit $r; }'
  # The unit hides the controller's directory (InaccessiblePaths=): the profile refuses its unmount
  # (each run has a mount namespace of its own: the unmount without the profile changes nothing).
  as_props="-p InaccessiblePaths=-$ctl_dir" only_the_profile_refuses "refuse the unmount of a path the unit hides" \
    "umount $ctl_dir"
  # Another process's environment.
  probe_refuses "refuse /proc/1/environ" "Permission denied" ': </proc/1/stat' ': </proc/1/environ'
  ok "mounts but the namespaces', the unmount of a hidden path, and /proc/1/environ are refused"
}

# N9: each tool under the agent's rules stacked with its own profile; what each may and may not reach.
scenario_stacks() {
  has_probe || return 0
  local t out got dev
  # nft: rules from a file it may read are parsed (a syntax error); the agent's state is refused.
  probe_refuses "refuse the agent's state to nft" "Permission denied" \
    'nft -c -f /etc/protocols 2>&1 | grep -q "syntax error"' 'nft -c -f /var/lib/torngat/node.json'
  # ip: the same pair; a block device (the node's first disk, looked for here: in the probe's sh a
  # failed `: <file` ends the shell, so no `||` after it runs); ip netns exec (no exec rule, no sysfs
  # mount).
  probe_refuses "refuse the agent's state to ip" "Permission denied" \
    '! { ip -b /usr/share/iproute2/rt_protos 2>&1 | grep -q "Permission denied"; }' 'ip -b /var/lib/torngat/node.json'
  dev=$(guest 'for d in /dev/vda /dev/sda /dev/nvme0n1; do [ -b $d ] && { echo $d; break; }; done; true')
  [ -n "$dev" ] || fail "no disk to refuse to ip (/dev/vda, /dev/sda, /dev/nvme0n1)"
  probe_refuses "refuse the block device $dev to ip" "Permission denied" ": <$dev" "ip -b $dev"
  out=$(as_probe 'ip netns add l0-stacks && ip netns exec l0-stacks /usr/bin/true; r=$?; ip netns del l0-stacks; exit $r' 2>&1) &&
    fail "ip netns exec runs a program under the ip profile"
  [[ ${out,,} == *"permission denied"* ]] || fail "ip netns exec failed, but not for the expected reason: $out"
  guest 'ip netns del l0-stacks 2>/dev/null; true'
  ok "ip netns add works under the stack, ip netns exec is refused"
  # lvm: its configuration written to a file of its own runtime directory, and refused in the agent's
  # state (lvm reads no command file given as an argument on this version).
  probe_refuses "refuse the agent's state to lvm" "Permission denied" \
    'lvm config --file /run/lvm/.l0 >/dev/null && rm /run/lvm/.l0' \
    'lvm config --file /var/lib/torngat/.l0 >/dev/null; r=$?; rm -f /var/lib/torngat/.l0; exit $r'
  # cryptsetup: a file under /usr is read (not LUKS: exit 1), the agent's state refused (exit 4, as
  # root it is read: exit 1). Without locks: a lock on a plain file is not the point here.
  probe_refuses "refuse the agent's state to cryptsetup" "access denied" \
    'cryptsetup isLuks --disable-locks /usr/lib/os-release; [ $? = 1 ]' \
    'cryptsetup isLuks --disable-locks /var/lib/torngat/node.json'
  # zpool: only with ZFS on the node.
  if guest 'test -e /sys/module/zfs && command -v zpool >/dev/null'; then
    # The control: zpool runs under the stack (exit 0, with or without pools). A search for pools in
    # the agent's state fails only on a refusal (it fails too when it finds none).
    probe_refuses "refuse the agent's state to zpool" "Permission denied" 'zpool list -H >/dev/null' \
      'o=$(zpool import -d /var/lib/torngat 2>&1); echo "$o"; case $o in *"Permission denied"*) exit 1 ;; esac'
    if [ -n "${ZFS_DISK:-}" ]; then
      # A /dev/disk/by-id path (the agent finds pools there, below), its first 16 MiB zero (as the
      # agent formats nothing else).
      case $ZFS_DISK in /dev/disk/by-id/?*) ;; *) fail "ZFS_DISK $ZFS_DISK: not a /dev/disk/by-id path" ;; esac
      guest "cmp -s -n 16777216 $ZFS_DISK /dev/zero" || fail "ZFS_DISK $ZFS_DISK: its first 16 MiB are not zero"
      # The pool made by root and exported, as an operator makes one (a whole disk is written: the
      # profile refuses that to the agent, the control); then what the agent does, under its zfs
      # tools' stack (aa-exec, one command each: the agent's rules run no shell): the import from
      # the agent's search directory, a volume made and destroyed, the export. The label of zpool
      # started by the probe read from a root shell while it runs. Whatever fails, root destroys the
      # pool and clears its labels (a destroyed pool keeps them), then the disk's start.
      local c zpool_out zstack="torngat-agent//&torngat-agent-zfs"
      local zclean="{ zpool list -H l0-stacks >/dev/null 2>&1 || zpool import -N -d /dev/disk/by-id -o cachefile=none l0-stacks; } &&
        zpool destroy -f l0-stacks && for p in $ZFS_DISK-part*; do zpool labelclear -f \$p; done; wipefs -q -a $ZFS_DISK &&
        dd if=/dev/zero of=$ZFS_DISK bs=1M count=16 status=none"
      zpool_out=$(guest "$(as_label "$zstack" "zpool create -o cachefile=none l0-stacks $ZFS_DISK")" 2>&1) &&
        { guest "$zclean"; fail "the zfs tools' stack made a pool on a whole disk"; }
      [[ $zpool_out == *"Error preparing/labeling disk"* ]] || fail "zpool create under the stack failed, but not on the disk: $zpool_out"
      guest "zpool create -o cachefile=none l0-stacks $ZFS_DISK && zpool export l0-stacks" || fail "root could not make the pool"
      for c in "zpool import -N -d /dev/disk/by-id -o cachefile=none l0-stacks" "zfs create -V 64M l0-stacks/v" \
        "zfs destroy l0-stacks/v" "zpool export l0-stacks"; do
        zpool_out=$(guest "$(as_label "$zstack" "$c")" 2>&1) && continue
        guest "$zclean"
        fail "under the zfs tools' stack, $c failed: $zpool_out"
      done
      got=$(label /usr/sbin/zpool events -f)
      [[ $got == *torngat-agent-zfs* ]] || { guest "$zclean"; fail "zpool started by the probe is not stacked with torngat-agent-zfs: $got"; }
      guest "$zclean" || fail "root could not destroy the pool"
      ok "a pool on $ZFS_DISK: not made by the zfs tools' stack (root makes it), imported, given a volume and exported under it"
    fi
  else
    note "no ZFS on this node: zpool not checked"
  fi
  # Each tool's label, by aa-exec, with the agent's group tss (the profiles deny dac_override: without
  # the group the TPM's mode refuses it, whatever the profile): the TPM refused (the control: the
  # agent's own label opens it); the system manager's socket reached (N9, not covered: the image's
  # kernel does not mediate unix sockets; the day it is refused, turn this around and change N9).
  guest "$(as_label torngat-agent '/usr/bin/dd if=/dev/tpmrm0 of=/dev/null count=0 status=none')" ||
    fail "the agent's own label does not open the TPM (the control)"
  for t in lvm cryptsetup zfs ip nft; do
    if out=$(guest "$(as_label "torngat-agent//&torngat-agent-$t" '/usr/bin/dd if=/dev/tpmrm0 of=/dev/null count=0 status=none')" 2>&1); then
      fail "torngat-agent-$t opens the TPM"
    fi
    [[ $out == *"Permission denied"* ]] || fail "torngat-agent-$t: the TPM refused, but not for the expected reason: $out"
    out=$(guest "$(as_label "torngat-agent//&torngat-agent-$t" 'systemctl is-system-running')" 2>&1) ||
      [[ $out == degraded || $out == starting ]] ||
      fail "torngat-agent-$t no longer reaches the system manager ($out): turn this check around and change N9"
  done
  ok "each tool's stack: the TPM refused; the system manager still reached (N9, not covered)"
  # A stacked child is killed by the agent's own label (the timeout's SIGKILL, KillMode=mixed).
  # (bash builtins only: the agent's profile runs no sleep or seq; the child's argv[0] tells the exec)
  out=$(guest "aa-exec -p torngat-agent -- /usr/bin/bash --norc -c '/usr/sbin/ip monitor >/dev/null & p=\$!
    for ((i = 0; i < 200000; i++)); do read -r -d \"\" c </proc/\$p/cmdline; [[ \$c == */ip ]] && break; done
    kill -KILL \$p; wait \$p; echo \$?'" 2>/dev/null)
  [ "${out##*$'\n'}" = 137 ] || fail "a stacked ip was not killed by the agent's label: $out"
  ok "a stacked child is killed by the agent (SIGKILL across the stack)"
}

# N10, P4 (Q73 a): the agent's rules refuse the root's device by each of its names and through a loop
# device, and open another device-mapper device; from a root shell, the spec's L0 7 facts. Nothing is
# printed of the device's content or of its table but the shape of the key field.
scenario_rootdev() {
  local dev node rule other name luks out
  dev=$(guest mountpoint -d /)
  node=$(guest "readlink /sys/dev/block/$dev")
  node=${node##*/}
  rule=$(guest cat /run/torngat-apparmor/root-device)
  [ "$rule" = "deny /dev/$node rwklmx,  # $dev" ] || fail "the root device's rule is '$rule', / is $dev ($node)"
  ok "the root device's rule names the device of / ($node, $dev)"
  has_probe || return 0
  other=$(guest "ls /dev | grep -E '^dm-[0-9]+\$' | grep -vx $node | head -1")
  [ -n "$other" ] || fail "no other device-mapper device to open (the control)"
  local names
  names=$(guest "for l in /dev/disk/by-*/*; do [ \"\$(readlink -f \$l)\" = /dev/$node ] && echo \$l; done; true")
  [ -n "$names" ] || fail "no /dev/disk/by-* link to the root's mapping"
  for name in "/dev/$node" /dev/mapper/root $names; do
    probe_refuses "refuse the root's device as $name" "Permission denied" \
      "dd if=/dev/$other of=/dev/null count=1 status=none" "dd if=$name of=/dev/null count=1 status=none"
  done
  probe_refuses "refuse the root's device through a loop device" "Permission denied" \
    "dd if=/dev/$other of=/dev/null count=1 status=none" "l=\$(losetup -f --show -r /dev/$node) || exit 1; losetup -d \$l; exit 0"
  ok "the agent's rules refuse the root's device by each of its names ($(wc -w <<<"$names") under /dev/disk) and through a loop device"
  # L0 7 (e): a second mapping over the mounted root is refused by the kernel (busy).
  if out=$(guest "dmsetup create l0-second --table '0 8 linear /dev/mapper/root 0'" 2>&1); then
    guest 'dmsetup remove l0-second'
    fail "a second mapping over the mounted root was made"
  fi
  [[ ${out,,} == *busy* ]] || fail "the second mapping failed, but not as busy: $out"
  # (f1) The root's key field is a keyring reference (only its shape is printed).
  [ "$(guest "dmsetup table root | awk '\$3 == \"crypt\" { split(\$5, k, \":\"); print (k[1] == \"\" && k[3] == \"logon\") ? \"reference\" : \"other\" }'")" = reference ] ||
    fail "the root's key field is not a keyring reference"
  ok "L0 7 (e, f1): a second mapping over the root is busy; its table holds a keyring reference"
  # (f2) On a root sealed to the TPM: PCR 15 is not zero, and the TPM does not give its key again.
  if [ "$(guest cat /run/torngat/root-unlock)" = key-file ]; then
    note "the root is unlocked by a key file, not the TPM: L0 7 (f2) does not apply"
    return 0
  fi
  [[ $(guest 'cat /sys/class/tpm/tpm0/pcr-sha256/15') =~ ^0+$ ]] && fail "PCR 15 is zero after boot"
  luks=$(guest "cryptsetup status root | awk '\$1 == \"device:\" { print \$2 }'")
  [ -n "$luks" ] || fail "the root's encrypted partition was not found"
  # Its messages only (no key is printed): a failure for another reason does not count.
  if out=$(guest "systemd-cryptsetup attach l0-probe $luks - tpm2-device=auto,headless=1" 2>&1); then
    guest 'systemd-cryptsetup detach l0-probe'
    fail "L0 7 (f2): the TPM gave the root's key after boot (closed again): P4 is open, change N10"
  fi
  [[ $out == *"Failed to unseal secret using TPM2"* || $out == *"No TPM2 metadata matching the current system state"* ]] ||
    fail "L0 7 (f2): the attach failed, but not because the TPM refused: $out"
  ok "L0 7 (f2): PCR 15 is not zero and the TPM does not give the root's key after boot"
}

# S6-N5 (#144 S2-6f): on a member the serving program's wipe, started by hand, fails and removes
# nothing (its unit asserts that the controller program's member directory is gone); on a node that
# holds no membership it empties the directory, as its own user, and so do the operators' and the
# customers' program's (#571).
scenario_wipe() {
  local dir=/var/lib/torngat-controller-serve unit=torngat-controller-serve-wipe.service before t=0
  local member said rc=0 name user
  [ "$(guest systemctl show -P LoadState "$unit")" = loaded ] || fail "$unit is not installed"
  member=$(guest "if test -e $ctl_dir/member; then echo yes; else echo no; fi") || fail "cannot look at $ctl_dir"
  if [ "$member" = yes ]; then
    before=$(guest "stat -c '%n %i' $dir/tls/*.key") || fail "no server key in $dir/tls"
    # Refused or not, the start stops both programs (Conflicts=), and only the agent's start brings
    # them back: asked for whatever fails below.
    trap 'guest systemctl restart torngatd || true' EXIT
    # Exit 1 is a start that failed; ssh's own failure is 255. Only the message says that the assertion
    # refused it: systemd forgets an inactive unit at once, and `systemctl show` then says
    # AssertResult=no with no time, whatever happened.
    said=$(guest "LC_ALL=C systemctl start $unit 2>&1") || rc=$?
    [ "$rc" = 1 ] || fail "$unit on a member: systemctl start exited $rc, not 1: $said"
    case $said in
      *"Assertion failed on job for $unit."*) ;;
      *) fail "$unit was not refused by its assertion: $said" ;;
    esac
    case $(guest systemctl show -P ActiveState torngat-controller.service) in
      inactive | failed) ;;
      *) fail "torngat-controller still runs after $unit was started" ;;
    esac
    [ "$(guest "stat -c '%n %i' $dir/tls/*.key")" = "$before" ] || fail "$unit removed a member's server keys"
    guest systemctl restart torngatd
    trap - EXIT
    until guest "systemctl -q is-active torngat-controller && systemctl -q is-active torngat-controller-serve &&
      systemctl -q is-active torngat-controller-schedule"; do
      sleep 2; t=$((t + 2)); ((t < 60)) || fail "the controller's programs did not start again"
    done
    ok "S6-N5: on a member the serving program's wipe is refused, its keys as they were"
  else
    while read -r name user <&3; do
      dir=/var/lib/torngat-controller-$name unit=torngat-controller-$name-wipe.service
      guest "install -d -m 0700 -o $user -g $user $dir $dir/tls $dir/uploads &&
        install -m 0600 -o $user -g $user /dev/null $dir/tls/lab"
      guest systemctl start "$unit" || fail "$unit failed"
      [ -z "$(guest ls -A "$dir")" ] || fail "$unit left something in $dir"
      ok "S6-N5: with no membership $unit empties its program's directory"
    done 3<<EOF
serve torngat-serving
platform torngat-platform
tenant torngat-tenant
EOF
  fi
}

# W3: a lower ptrace scope written for the next boot does not take (needs a reboot).
scenario_reboot() {
  ! guest test -e "$lab_sysctl" || fail "$lab_sysctl exists on the node: not overwritten (remove it by hand first)"
  guest "printf 'kernel.yama.ptrace_scope = 1\\n' >$lab_sysctl"
  trap 'guest rm -f "$lab_sysctl" || true' EXIT
  guest systemctl reboot || true
  sleep 20
  local t=0
  until guest true 2>/dev/null; do
    sleep 10; t=$((t + 10)); ((t < wait_boot)) || fail "the node did not come back"
  done
  [ "$(guest sysctl -n kernel.yama.ptrace_scope)" = 3 ] || fail "the ptrace scope is lower after a reboot with $lab_sysctl"
  guest rm -f "$lab_sysctl"
  trap - EXIT
  ok "W3: a lower ptrace scope in /etc/sysctl.d does not take"
}

all="tpm unit syscalls kernel memory inventory path profile stacks rootdev"
if [ "${1:-}" = list ]; then
  echo "scenarios: $all wipe reboot (wipe stops the controller's programs for some seconds, reboot reboots the node; neither in the default run)"
  exit 0
fi
: "${NODE:?set NODE to the address of the test node}"
: "${SSH_KEY:?set SSH_KEY to the private key of its root user}"
for s in ${*:-$all}; do
  declare -F "scenario_$s" >/dev/null || fail "no scenario $s (see: hardening.sh list)"
  "scenario_$s"
done
