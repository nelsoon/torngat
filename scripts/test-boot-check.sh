#!/usr/bin/env bash
# Table test for what the image's boot check waits for (waiting_for in
# image/mkosi.extra/usr/lib/torngat/boot-check): on a node that has joined, the ready marker that
# torngatd writes after its first completed comparison with its controller; on a node that has not, nothing of it. It runs the script's
# own function (extracted, with its paths moved under a temporary tree and systemctl replaced).
# Also its 30 s wait (healthy_for_30s), on a clock of its own: on a member of the store, the
# controller program active and not restarting.
# Usage: scripts/test-boot-check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
script=image/mkosi.extra/usr/lib/torngat/boot-check
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
pass=0 fail=0

report() { # WANT GOT LABEL
  if [ "$2" = "$1" ]; then
    pass=$((pass + 1)); printf 'ok    %s\n' "$3"
  else
    fail=$((fail + 1)); printf 'FAIL  %s (want "%s", got "%s")\n' "$3" "$1" "$2"
  fi
}

# From waiting_for to the end, without the last line (the call of healthy_for_30s).
body=$(sed -n '/^waiting_for() {/,$p' "$script" | sed '$d')
[ "$(tail -n 1 "$script")" = healthy_for_30s ] || { echo "FAIL  $script does not end with healthy_for_30s"; exit 1; }
[ -n "$body" ] || { echo "FAIL  no waiting_for in $script"; exit 1; }
moved=$(sed -e "s|/run/torngat|$T/run/torngat|g" -e "s|/var/lib/torngat|$T/var/lib/torngat|g" \
  -e "s|/usr/lib/extension-release.d|$T/usr/lib/extension-release.d|g" \
  -e "s|/proc/sys/kernel/yama|$T/proc/sys/kernel/yama|g" -e "s|/proc/swaps|$T/proc/swaps|g" \
  -e "s|/sys/kernel/security|$T/sys/kernel/security|g" <<<"$body")
# Every absolute path it looks at is moved: the test must never look at this machine's. (uptime_s reads
# /proc/uptime: the test replaces it with a clock of its own.)
stray=$(grep -vE '^[[:space:]]*#' <<<"$moved" | grep -v "^uptime_s() " | grep -oE '(^|[ "(<])/(run|var|usr|etc|proc|sys)/[^ ")]*' | grep -v "$T" || true)
report "" "$stray" "every path waiting_for looks at is moved under the test tree"
say() { :; }
eval "$moved"
# Every unit active, or none, torngat-controller as CTL says (active, restarting: active with
# another run at each sample, inactive: no run); is-failed: only torngat-controller, when FAILED=yes.
systemctl() {
  case "$1 $2" in
    "-q is-failed") [ "${FAILED:-no}" = yes ] && [ "$3" = torngat-controller.service ] ;;
    "-q is-active")
      if [ "$3" = torngat-controller.service ]; then
        [ "${CTL:-active}" != inactive ]
      else
        [ "${ACTIVE:-yes}" = yes ]
      fi ;;
    "show -P")
      local u
      for u in "${@:4}"; do
        case "$u ${CTL:-active}" in
          "torngatd.service "*) echo agent-run ;;
          "torngat-controller.service active") echo ctl-run ;;
          "torngat-controller.service restarting") echo "ctl-run-$CLOCK" ;;
          "torngat-controller.service inactive") echo ;;
          *) echo "unexpected unit $u" >&2; return 2 ;;
        esac
      done ;;
    *) echo "unexpected systemctl $*" >&2; return 2 ;;
  esac
}
# The clock: 5 s a pause; after 20 pauses (100 s) the wait gives up, unhealthy.
uptime_s() { echo "$CLOCK"; }
pause() { CLOCK=$((CLOCK + 5)); ((CLOCK < 100)) || exit 3; }
waits() { (CLOCK=0; healthy_for_30s); echo $?; }

mkdir -p "$T/run/torngat" "$T/var/lib/torngat" "$T/usr/lib/extension-release.d"
touch "$T/usr/lib/extension-release.d/extension-release.torngat-platform"
# The node's hardening as a hardened kernel shows it (#144 step 1).
mkdir -p "$T/proc/sys/kernel/yama" "$T/sys/kernel/security"
hardened() {
  echo 3 >"$T/proc/sys/kernel/yama/ptrace_scope"
  echo 'none integrity [confidentiality]' >"$T/sys/kernel/security/lockdown"
  printf 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n' >"$T/proc/swaps"
}
reset() { rm -f "$T/run/torngat/ready" "$T/var/lib/torngat/node.json"; ACTIVE=yes; FAILED=no; CTL=active; hardened; }
member() { printf '{\n  "name": "n1",\n  "member": {\n    "id": 5\n  }\n}\n' >"$T/var/lib/torngat/node.json"; }

# Each part of the hardening missing: never healthy, whatever else holds.
yama="Yama's ptrace scope to be 3" locked="the kernel to be locked down (confidentiality)"
for scope in 0 1 2 ''; do
  reset; touch "$T/var/lib/torngat/node.json" "$T/run/torngat/ready"
  echo "$scope" >"$T/proc/sys/kernel/yama/ptrace_scope"
  report "$yama" "$(waiting_for)" "ptrace scope '$scope': not healthy"
done
reset; rm "$T/proc/sys/kernel/yama/ptrace_scope"
report "$yama" "$(waiting_for)" "no Yama: not healthy"
for mode in 'none [integrity] confidentiality' '[none] integrity confidentiality' ''; do
  reset; echo "$mode" >"$T/sys/kernel/security/lockdown"
  report "$locked" "$(waiting_for)" "lockdown '$mode': not healthy"
done
reset; rm "$T/sys/kernel/security/lockdown"
report "$locked" "$(waiting_for)" "no lockdown file: not healthy"
reset; printf '/dev/dm-3\t\t\t\tpartition\t1048572\t\t0\t\t-2\n' >>"$T/proc/swaps"
report "no swap to be on" "$(waiting_for)" "a swap on: not healthy"
reset; rm "$T/proc/swaps"
report "no swap to be on" "$(waiting_for)" "no /proc/swaps: not healthy"
reset; member; touch "$T/run/torngat/ready"; echo 1 >"$T/proc/sys/kernel/yama/ptrace_scope"
report 3 "$(waits)" "member, ptrace scope 1: never healthy"

reset
report "" "$(waiting_for)" "not joined, no marker: healthy"
touch "$T/run/torngat/ready"
report "" "$(waiting_for)" "not joined, marker: healthy"

reset; touch "$T/var/lib/torngat/node.json"
report "torngatd to complete a comparison with its controller" "$(waiting_for)" "joined, no marker: not healthy"
touch "$T/run/torngat/ready"
report "" "$(waiting_for)" "joined, marker: healthy"
FAILED=yes
report "torngat-controller not to be failed" "$(waiting_for)" "joined, marker, controller program failed: not healthy"
FAILED=no
ACTIVE=no
report "systemd-networkd to be active" "$(waiting_for)" "joined, marker, services down: not healthy"

reset; touch "$T/var/lib/torngat/node.json" "$T/run/torngat/ready"
rm "$T/usr/lib/extension-release.d/extension-release.torngat-platform"
report "the platform extension to be merged" "$(waiting_for)" "joined, marker, no platform extension: not healthy"

# A member of the store: the controller program must be active, and stay one run for 30 s.
touch "$T/usr/lib/extension-release.d/extension-release.torngat-platform"
reset; member; touch "$T/run/torngat/ready"
CTL=inactive
report "torngat-controller to be active" "$(waiting_for)" "member, controller program not active: not healthy"
CTL=active
report "" "$(waiting_for)" "member, controller program active: healthy"
CTL=restarting
report 3 "$(waits)" "member, controller program active but restarting: never healthy"
CTL=active
report 0 "$(waits)" "member, controller program stable for 30 s: healthy"
ACTIVE=no
report 3 "$(waits)" "member, services down: never healthy"
# A node without a section: the controller program does not run.
reset; touch "$T/var/lib/torngat/node.json" "$T/run/torngat/ready"; CTL=inactive
report "" "$(waiting_for)" "no section, controller program inactive: healthy"
report 0 "$(waits)" "no section, controller program inactive for 30 s: healthy"

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
