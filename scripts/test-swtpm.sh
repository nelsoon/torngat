#!/usr/bin/env bash
# Checks that `scripts/swtpm.sh start` exits non-zero and prints nothing to eval when swtpm does not
# come up (a failing swtpm_setup, a failing swtpm), so `out=$(scripts/swtpm.sh start) && eval "$out"`
# fails the step. Uses fake tools in a temporary PATH; starts no TPM.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
port=23219
trap 'rm -rf "$tmp" "target/swtpm-$port"' EXIT
mkdir "$tmp/bin" "$tmp/cfg"
touch "$tmp/cfg/swtpm_setup.conf"
printf 'statedir = %s\n' "$tmp/ca" >"$tmp/cfg/swtpm-localca.conf"
printf '#!/bin/sh\nexit 0\n' >"$tmp/bin/swtpm_ioctl"
pass=0 fail=0
check() { # check LABEL WANT-FAIL BROKEN-TOOL ("" for none): the tool named exits 1, the others 0
  local label=$1 wantfail=$2 broken=$3 out status=0 t
  for t in swtpm_setup swtpm; do
    if [ "$t" = "$broken" ]; then printf '#!/bin/sh\nexit 1\n' >"$tmp/bin/$t"; else printf '#!/bin/sh\nexit 0\n' >"$tmp/bin/$t"; fi
  done
  chmod +x "$tmp"/bin/*
  out=$(PATH="$tmp/bin:$PATH" XDG_CONFIG_HOME="$tmp/cfg" SWTPM_PORT=$port scripts/swtpm.sh start 2>/dev/null) || status=$?
  if [ "$wantfail" = no ] && [ "$status" = 0 ] && ! { grep -q "^export TORNGAT_TEST_TCTI=" <<<"$out" && grep -q "^export TORNGAT_TEST_EK_CA=" <<<"$out"; }; then
    echo "FAIL  $label: the export lines are not both printed: '$out'" >&2
    fail=$((fail + 1))
  elif { [ "$wantfail" = no ] && [ "$status" = 0 ]; } || { [ "$wantfail" = yes ] && [ "$status" != 0 ] && [ -z "$out" ]; }; then
    echo "ok    $label"
    pass=$((pass + 1))
  else
    echo "FAIL  $label: status $status, output '$out'" >&2
    fail=$((fail + 1))
  fi
}
check "start with working tools exits 0" no ""
check "a failing swtpm_setup fails the start, with no output" yes swtpm_setup
check "a failing swtpm fails the start, with no output" yes swtpm

# With a real swtpm: the slot rules (port 23583, stopped by exact PID).
if command -v swtpm >/dev/null && command -v swtpm_setup >/dev/null && command -v swtpm_ioctl >/dev/null && command -v flock >/dev/null; then
  rport=23583
  rdir=$(pwd)/target/swtpm-$rport
  pidof_swtpm() { cat "$rdir/pid" 2>/dev/null || true; }
  cleanup() { local p; p=$(pidof_swtpm); [ -z "$p" ] || kill "$p" 2>/dev/null || true; rm -rf "$tmp" "target/swtpm-$port" "$rdir" target/swtpm-23587; }
  trap cleanup EXIT
  real() { SWTPM_PORT=$rport "$@"; }
  ok() { echo "ok    $1"; pass=$((pass + 1)); }
  bad() { echo "FAIL  $1" >&2; fail=$((fail + 1)); }
  lock=$tmp/slot.lock
  # Started under flock: the swtpm must not keep the lock after flock exits.
  out=$(real flock "$lock" scripts/swtpm.sh start 2>/dev/null) || out=""
  eval "$out"
  if [ -n "${TORNGAT_SWTPM_OWNER:-}" ] && [ -n "$(pidof_swtpm)" ]; then ok "a real start prints its owner and runs"; else bad "a real start prints its owner and runs: '$out'"; fi
  if flock -n "$lock" true; then ok "the swtpm started under flock holds no inherited descriptor"; else bad "the swtpm started under flock holds the lock"; fi
  rpid=$(pidof_swtpm)
  if real scripts/swtpm.sh start >/dev/null 2>"$tmp/err"; then bad "a second start on a busy port is refused"
  elif grep -q "$rport" "$tmp/err" && grep -q "$rpid" "$tmp/err" && [ "$(pidof_swtpm)" = "$rpid" ]; then ok "a second start on a busy port is refused, naming port and pid, and leaves it running"
  else bad "the refusal names the port and pid: $(cat "$tmp/err")"; fi
  if env -u TORNGAT_SWTPM_OWNER SWTPM_PORT=$rport scripts/swtpm.sh stop >/dev/null 2>"$tmp/err"; then bad "a stop without ownership is refused"
  elif grep -q "$rpid" "$tmp/err" && kill -0 "$rpid" 2>/dev/null; then ok "a stop without ownership is refused and leaves it running"
  else bad "a refused stop names the pid and leaves it running: $(cat "$tmp/err")"; fi
  # An owner file that is missing (the variable is unset too) is a refusal while the swtpm runs.
  cp "$rdir/owner" "$tmp/owner.keep"
  rm "$rdir/owner"
  if env -u TORNGAT_SWTPM_OWNER SWTPM_PORT=$rport scripts/swtpm.sh stop >/dev/null 2>&1; then bad "a stop with no owner file is refused"
  elif kill -0 "$rpid" 2>/dev/null; then ok "a stop with no owner file is refused and leaves it running"
  else bad "a stop with no owner file left it running"; fi
  cp "$tmp/owner.keep" "$rdir/owner"
  # A swtpm whose pid file is gone is not shut down by a non-owner's stop.
  cp "$rdir/pid" "$tmp/pid.keep"
  rm "$rdir/pid"
  env -u TORNGAT_SWTPM_OWNER SWTPM_PORT=$rport scripts/swtpm.sh stop >/dev/null 2>&1 || true
  sleep 1
  if kill -0 "$rpid" 2>/dev/null; then ok "a non-owner's stop with the pid file gone leaves the swtpm running"; else bad "a non-owner's stop with the pid file gone shut the swtpm down"; fi
  cp "$tmp/pid.keep" "$rdir/pid"
  cp "$tmp/owner.keep" "$rdir/owner"
  # A pid file naming another port's swtpm (a reused pid) is not live: no refusal, and that swtpm is left alone.
  oport=23587
  mkdir -p "target/swtpm-$oport"
  cp "$rdir/pid" "target/swtpm-$oport/pid"
  if env -u TORNGAT_SWTPM_OWNER SWTPM_PORT=$oport scripts/swtpm.sh stop >/dev/null 2>&1 && kill -0 "$rpid" 2>/dev/null; then ok "a pid file naming another port's swtpm is not live"; else bad "a pid file naming another port's swtpm counts as live"; fi
  rm -rf "target/swtpm-$oport"
  if real scripts/swtpm.sh stop >/dev/null 2>&1; then
    for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$rpid" 2>/dev/null || break; sleep 0.5; done
    if kill -0 "$rpid" 2>/dev/null; then bad "the owner's stop ends the swtpm"; else ok "the owner's stop ends the swtpm"; fi
  else bad "the owner's stop works"; fi
else
  echo "skip  swtpm, swtpm_setup, swtpm_ioctl or flock is not installed: the real-swtpm cases did not run"
fi
echo "swtpm: $pass passed, $fail failed"
[ "$fail" = 0 ]
