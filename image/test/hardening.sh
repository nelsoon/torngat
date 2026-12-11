#!/usr/bin/env bash
# Lab test of the node's hardening (#144 step 1, S1-8; docs/SECURITY-NOTES.md "the controller
# program", N7, N8, N10): the agent's bound, the kernel's settings, that no process reads the
# controller program's memory, which long-running processes hold the capabilities that would, and
# the one path still open (N10, H8).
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
ctl_dir=/var/lib/torngat-controller
ca_key=$ctl_dir/pki/ca.key
lab_sysctl=/etc/sysctl.d/10-torngat-lab-w3.conf

guest() {
  ssh -i "$SSH_KEY" -p "$port" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "root@$NODE" "$@"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
note() { echo "NOTE: $*"; }
# A command run on the node under the agent's bound, as root (what the agent can do).
as_agent() {
  guest systemd-run --quiet --pipe --wait --collect -p "CapabilityBoundingSet=$agent_caps" \
    -p NoNewPrivileges=yes -- /bin/sh -c "$1"
}
ctl_pid() { guest systemctl show -P MainPID torngat-controller.service; }

# Before anything: the TPM's device must stay open to root without CAP_DAC_OVERRIDE (lab-only
# default: if udev gives it another owner, the agent's TPM helper fails on every node).
scenario_tpm() {
  local owner
  owner=$(guest 'stat -c "%U:%G %a" /dev/tpmrm0 2>/dev/null || echo none')
  note "/dev/tpmrm0: $owner"
  [ "$owner" = none ] && { note "no TPM on this node"; return; }
  as_agent ': </dev/tpmrm0' || fail "/dev/tpmrm0 cannot be opened under the agent's bound ($owner)"
  ok "the TPM opens under the agent's bound"
}

# N7: the agent's unit as shipped, and its process.
scenario_unit() {
  local got pid
  got=$(guest systemctl show -P CapabilityBoundingSet torngatd.service)
  [ "$(tr ' ' '\n' <<<"${got^^}" | sort | xargs)" = "$(tr ' ' '\n' <<<"$agent_caps" | sort | xargs)" ] ||
    fail "torngatd's bounding set is $got"
  for p in NoNewPrivileges=yes DevicePolicy=closed ProtectProc=invisible LimitCORE=0; do
    [ "$(guest systemctl show -P "${p%%=*}" torngatd.service)" = "${p#*=}" ] || fail "torngatd: not $p"
  done
  pid=$(guest systemctl show -P MainPID torngatd.service)
  [ "$pid" != 0 ] || fail "torngatd is not running"
  guest "grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$pid/status" || fail "torngatd has no NoNewPrivs"
  # Its standard input is /dev/null, and it holds its socket once, listening.
  [ "$(guest readlink "/proc/$pid/fd/0")" = /dev/null ] || fail "torngatd's standard input is not /dev/null"
  # StandardInput=socket: the socket comes as standard input only, not also as LISTEN_FDS.
  ! guest "tr '\\0' '\\n' </proc/$pid/environ | grep -q '^LISTEN_FDS='" || fail "torngatd was given LISTEN_FDS"
  [ "$(guest stat -c '%U:%G %a' /run/torngat/agent.sock)" = "root:torngat-controller 660" ] ||
    fail "the agent's socket is not root:torngat-controller 0660"
  [ "$(guest stat -c '%U:%G %a' /run/torngat-meta)" = "root:torngat-meta 2750" ] ||
    fail "/run/torngat-meta is not root:torngat-meta 2750"
  ok "the agent's unit and process: the bound, no new privileges, its devices, its socket"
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
  # Set in the initrd (lab-only): systemd-sysctl ran there.
  guest "journalctl -b -o cat -u systemd-sysctl.service | grep -q ." || note "no journal of systemd-sysctl"
  ok "the kernel: Yama 3 and not lowered, lockdown confidentiality, the sysctls, no swap, the masks"
}

# N7, H7: root cannot read the controller program's memory, nor (under the agent's bound) its files.
scenario_memory() {
  local pid
  pid=$(ctl_pid)
  [ -n "$pid" ] && [ "$pid" != 0 ] || fail "the controller program is not running (a member of the store is needed)"
  # Not dumpable: the kernel gives its /proc files to root, not to its user.
  [ "$(guest stat -c %U "/proc/$pid/environ")" = root ] || fail "the controller program is dumpable"
  ! guest ": </proc/$pid/mem" 2>/dev/null || fail "root opens the controller program's memory"
  if guest command -v strace >/dev/null; then
    ! guest "timeout 5 strace -p $pid -e trace=none" >/dev/null 2>&1 || fail "root attaches strace to it"
  else
    note "no strace on the node: the ptrace check is the /proc/<pid>/mem one"
  fi
  ! as_agent ": <$ca_key" 2>/dev/null || fail "the agent's bound opens $ca_key"
  ! as_agent "chown root $ctl_dir" 2>/dev/null || fail "the agent's bound chowns $ctl_dir"
  ! as_agent "chmod 0755 $ctl_dir" 2>/dev/null || fail "the agent's bound chmods $ctl_dir"
  ! as_agent "ls $ctl_dir" >/dev/null 2>&1 || fail "the agent's bound lists $ctl_dir"
  ok "no root reading of the controller's memory; the agent's bound neither opens nor changes its files"
}

# N8: which long-running processes hold a capability that reads another's memory or files.
# Skipped: kernel threads (PPid 2), the test's own login (user.slice, limit 3), processes that end
# while read. The list (lab-only default), each with its reason in SECURITY-NOTES N8.
allowed_exe=" /usr/lib/systemd/systemd /usr/lib/systemd/systemd-journald /usr/lib/systemd/systemd-udevd
  /usr/bin/udevadm /usr/lib/systemd/systemd-logind /usr/sbin/sshd /usr/sbin/agetty /usr/sbin/ovs-vswitchd
  /usr/sbin/ovsdb-server /usr/sbin/dmeventd /usr/sbin/mdadm /usr/sbin/zed "
scenario_inventory() {
  local out
  guest 'systemctl is-active -q torngat-boot-check.service' || fail "the boot check has not passed yet"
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
    [[ $allowed_exe == *" $exe "* ]] || bad+="$pid $exe $eff; "
  done <<<"$out"
  [ -z "$bad" ] || fail "processes with one of the four capabilities, not on the list: $bad"
  ok "N8: only the listed processes hold CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_SYS_MODULE or CAP_SYS_PTRACE"
}

# N10, H8: the path still open. The agent can ask the system manager to run a command as any user,
# the controller's included. Recorded as open: the day this is refused, turn the test around on
# purpose (and N10 changes). Only the exit status of an open is read: the key is never printed.
scenario_path() {
  if as_agent "systemd-run --quiet --pipe --wait --collect -p User=torngat-controller -- /bin/sh -c ': <$ca_key'"; then
    ok "N10 (H8): the path through the system manager is still open, as SECURITY-NOTES states"
  else
    fail "N10 (H8): the path through the system manager is closed: turn this test around and change N10"
  fi
}

# W3: a lower ptrace scope written for the next boot does not take (needs a reboot).
scenario_reboot() {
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

all="tpm unit kernel memory inventory path"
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
