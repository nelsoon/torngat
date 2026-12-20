#!/usr/bin/env bash
# Starts a throwaway software TPM (swtpm) with an endorsement key certificate, for the TPM tests.
#   out=$(scripts/swtpm.sh start) && eval "$out"   # exports TORNGAT_TEST_TCTI and TORNGAT_TEST_EK_CA
#   (not eval "$(...)": it hides a failed start)
#   scripts/swtpm.sh stop
# One swtpm per port (SWTPM_PORT, default 2321). `start` refuses when the port's pid file names a live
# swtpm; it prints TORNGAT_SWTPM_OWNER too, and `stop` refuses a swtpm whose owner it is not given
# (the shell that evaluated the start has it), so an agent queued on a shared slot cannot stop the
# running agent's TPM. A stale swtpm (a run that was killed) is stopped by its exact PID, which the
# refusal names. swtpm starts with every descriptor above 2 closed, so it never holds a slot's flock.
set -euo pipefail
cd "$(dirname "$0")/.."
port=${SWTPM_PORT:-2321}
dir=$(pwd)/target/swtpm-$port
cfg=${XDG_CONFIG_HOME:-$HOME/.config}
live() { # the pid of the swtpm the pid file names, if it runs and serves this port (a reused pid does not count)
  local pid
  pid=$(cat "$dir/pid" 2>/dev/null) || return 1
  [ -n "$pid" ] && [ "$(cat "/proc/$pid/comm" 2>/dev/null)" = swtpm ] &&
    tr '\0' ' ' <"/proc/$pid/cmdline" | grep -qF -- "--server type=tcp,port=$port " && echo "$pid"
}
owned() { # this shell holds the owner token the start wrote (a missing or empty one never matches)
  local o
  o=$(cat "$dir/owner" 2>/dev/null) || return 1
  [ -n "$o" ] && [ "$o" = "${TORNGAT_SWTPM_OWNER:-}" ]
}
case "${1:-}" in
start)
  if pid=$(live); then
    echo "swtpm.sh: port $port already has a running swtpm (pid $pid); not starting. If it is a stale one, stop it with: kill $pid" >&2
    exit 1
  fi
  rm -rf "$dir" && mkdir -p "$dir/state"
  # Per-user swtpm CA (creates ~/.config/swtpm* once; never touches system files).
  [ -f "$cfg/swtpm_setup.conf" ] ||
    swtpm_setup --create-config-files >/dev/null
  swtpm_setup --tpm2 --tpmstate "$dir/state" --create-ek-cert --overwrite \
    --config "$cfg/swtpm_setup.conf" >"$dir/setup.log" 2>&1
  ca=$(grep -h '^statedir' "$cfg/swtpm-localca.conf" | sed 's/.*= *//')
  owner=$(cat /proc/sys/kernel/random/uuid)
  # Before swtpm runs, so a live swtpm of this script always has its owner recorded.
  echo "$owner" >"$dir/owner"
  (
    for f in /proc/self/fd/*; do
      n=${f##*/}
      if [ "$n" -ge 3 ]; then eval "exec $n>&-"; fi
    done
    exec swtpm socket --tpm2 --tpmstate dir="$dir/state" --flags not-need-init,startup-clear \
      --server type=tcp,port="$port" --ctrl type=tcp,port=$((port + 1)) \
      --pid file="$dir/pid" --daemon
  )
  echo "export TORNGAT_TEST_TCTI='swtpm:host=127.0.0.1,port=$port'"
  echo "export TORNGAT_TEST_EK_CA='$ca/issuercert.pem'"
  echo "export TORNGAT_SWTPM_OWNER='$owner'"
  ;;
stop)
  if pid=$(live) && ! owned; then
    echo "swtpm.sh: the swtpm on port $port (pid $pid) was not started by this shell; not stopping it. If it is a stale one, stop it with: kill $pid" >&2
    exit 1
  fi
  # Shut down through swtpm's control channel (its AppArmor profile may refuse signals), only for its owner.
  if owned; then swtpm_ioctl --tcp 127.0.0.1:$((port + 1)) -s 2>/dev/null || true; fi
  rm -f "$dir/pid" "$dir/owner"
  ;;
*) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
