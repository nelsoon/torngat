#!/usr/bin/env bash
# Lab test of the node's hardening (#144 step 1, S1-8; docs/SECURITY-NOTES.md "the controller
# program", N7, N8, N10): the agent's bound, system call filter and namespaces, the kernel's
# settings, that no process reads the controller program's memory with ptrace or /proc/<pid>/mem,
# which long-running processes hold the capabilities that would, and the one path still open (N10,
# H8).
#
#   NODE=ADDRESS SSH_KEY=KEY image/test/hardening.sh [SCENARIO...]   (no argument: all but reboot)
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
# the node and removes the file after: run it only against a test machine.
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
# and its namespaces, as torngatd.service sets them. ssh joins its arguments
# into one line for the node's shell: each is quoted once here, so that the bound and the command
# reach systemd-run whole.
as_agent() {
  guest "systemd-run --quiet --pipe --wait --collect -p $(printf %q "CapabilityBoundingSet=$agent_caps") \
    -p NoNewPrivileges=yes -p $(printf %q "SupplementaryGroups=${as_groups-$agent_groups}") \
    -p $(printf %q "SystemCallFilter=$agent_filter") -p SystemCallErrorNumber=EPERM \
    -p SystemCallArchitectures=native -p 'RestrictNamespaces=~user' -- /bin/sh -c $(printf %q "$1")"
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
# Skipped: kernel threads (PPid 2), the test's own login (user.slice, limit 3), processes that end
# while read. The list (lab-only default), each with its reason in SECURITY-NOTES N8.
allowed_exe=" /usr/lib/systemd/systemd /usr/lib/systemd/systemd-journald /usr/lib/systemd/systemd-udevd
  /usr/bin/udevadm /usr/lib/systemd/systemd-logind /usr/sbin/sshd /usr/lib/openssh/sshd-session
  /usr/sbin/agetty /usr/sbin/ovs-vswitchd /usr/sbin/ovsdb-server /usr/sbin/dmeventd /usr/sbin/mdadm
  /usr/sbin/zed "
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

all="tpm unit syscalls kernel memory inventory path"
if [ "${1:-}" = list ]; then
  echo "scenarios: $all reboot (reboot reboots the node; not in the default run)"
  exit 0
fi
: "${NODE:?set NODE to the address of the test node}"
: "${SSH_KEY:?set SSH_KEY to the private key of its root user}"
for s in ${*:-$all}; do
  declare -F "scenario_$s" >/dev/null || fail "no scenario $s (see: hardening.sh list)"
  "scenario_$s"
done
