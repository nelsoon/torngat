#!/usr/bin/env bash
# Table test for what the image's boot check waits for (waiting_for in
# image/mkosi.extra/usr/lib/torngat/boot-check): on a node that has joined, the ready marker that
# torngatd writes after its first completed comparison with its controller; on a node that has not, nothing of it. It runs the script's
# own function (extracted, with its paths moved under a temporary tree and systemctl replaced).
# Also its 30 s wait (healthy_for_30s), on a clock of its own: on a member of the store, the
# controller program, its serving program and its scheduling program active and not restarting.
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
  -e "s|/sys/kernel/security|$T/sys/kernel/security|g" -e "s|/sys/module/apparmor|$T/sys/module/apparmor|g" \
  -e "s|/sys/dev/block|$T/sys/dev/block|g" -e "s|/usr/lib/torngat/|$T/usr/lib/torngat/|g" \
  -e "s|/proc/\"\$pid\"|$T/proc/\"\$pid\"|g" <<<"$body")
# Every absolute path it looks at is moved: the test must never look at this machine's. (uptime_s reads
# /proc/uptime: the test replaces it with a clock of its own.)
stray=$(grep -vE '^[[:space:]]*#' <<<"$moved" | grep -v "^uptime_s() " | grep -oE '(^|[ "(<])/(run|var|usr|etc|proc|sys)/[^ ")]*' | grep -v "$T" || true)
report "" "$stray" "every path waiting_for looks at is moved under the test tree"
say() { :; }
eval "$moved"
# Every unit active, or none, torngat-controller as CTL says, torngat-controller-serve as SERVE,
# torngat-controller-schedule as SCHEDULE, torngat-controller-platform as PLATFORM,
# torngat-controller-tenant as TENANT and torngat-formulas as
# FORMULAS (active, restarting: active with another run at each sample, inactive: no run;
# PLATFORM=missing, TENANT=missing, FORMULAS=missing: no such unit; FORMULAS=activating: between two runs at each sample,
# seldom: at one in five, last: at the one 30 s after the first, ended: at each but the first;
# CTL=again: another run from 20 s on), and torngat-formulas-conditions as CONDITIONS, with the same
# words; is-failed: only torngat-controller, when FAILED=yes.
formulas_runs() { # FORMULAS or CONDITIONS
  case $1 in
    inactive | missing | activating) return 1 ;;
    seldom) ((CLOCK % 25 != 20)) ;;
    last) ((CLOCK != 30)) ;;
    ended) ((CLOCK == 0)) ;;
  esac
}
systemctl() {
  case "$1 $2" in
    "-q is-failed") [ "${FAILED:-no}" = yes ] && [ "$3" = torngat-controller.service ] ;;
    "-q is-active")
      case $3 in
        torngat-controller.service) [ "${CTL:-active}" != inactive ] ;;
        torngat-controller-serve.service) [ "${SERVE:-active}" != inactive ] ;;
        torngat-controller-schedule.service) [ "${SCHEDULE:-active}" != inactive ] ;;
        torngat-controller-platform.service) [[ ${PLATFORM:-active} != @(inactive|missing) ]] ;;
        torngat-controller-tenant.service) [[ ${TENANT:-active} != @(inactive|missing) ]] ;;
        torngat-formulas.service) formulas_runs "${FORMULAS:-active}" ;;
        torngat-formulas-conditions.service) formulas_runs "${CONDITIONS:-active}" ;;
        *) [ "${ACTIVE:-yes}" = yes ] ;;
      esac ;;
    "show -P")
      [ "$3" != MainPID ] || { [ "$4" = torngatd.service ] && echo 4242; return; }
      if [ "$3 $4" = "LoadState torngat-controller-platform.service" ]; then
        if [ "${PLATFORM:-active}" = missing ]; then echo not-found; else echo loaded; fi
        return
      fi
      if [ "$3 $4" = "LoadState torngat-controller-tenant.service" ]; then
        if [ "${TENANT:-active}" = missing ]; then echo not-found; else echo loaded; fi
        return
      fi
      if [ "$3 $4" = "LoadState torngat-formulas.service" ]; then
        if [ "${FORMULAS:-active}" = missing ]; then echo not-found; else echo loaded; fi
        return
      fi
      if [ "$3 $4" = "LoadState torngat-formulas-conditions.service" ]; then
        if [ "${CONDITIONS:-active}" = missing ]; then echo not-found; else echo loaded; fi
        return
      fi
      local u state
      for u in "${@:4}"; do
        state=${CTL:-active}
        [ "$u" != torngat-controller-serve.service ] || state=${SERVE:-active}
        [ "$u" != torngat-controller-schedule.service ] || state=${SCHEDULE:-active}
        [ "$u" != torngat-controller-platform.service ] || state=${PLATFORM:-active}
        [ "$u" != torngat-controller-tenant.service ] || state=${TENANT:-active}
        [ "$u" != torngat-formulas.service ] || state=${FORMULAS:-active}
        case "$u $state" in
          "torngatd.service "*) echo agent-run ;;
          "torngat-controller.service active") echo ctl-run ;;
          "torngat-controller.service restarting") echo "ctl-run-$CLOCK" ;;
          "torngat-controller.service again") if ((CLOCK < 20)); then echo ctl-run; else echo ctl-run-2; fi ;;
          "torngat-controller.service inactive") echo ;;
          "torngat-controller-serve.service active") echo serve-run ;;
          "torngat-controller-serve.service restarting") echo "serve-run-$CLOCK" ;;
          "torngat-controller-serve.service inactive") echo ;;
          "torngat-controller-schedule.service active") echo schedule-run ;;
          "torngat-controller-schedule.service restarting") echo "schedule-run-$CLOCK" ;;
          "torngat-controller-schedule.service inactive") echo ;;
          "torngat-controller-platform.service active") echo platform-run ;;
          "torngat-controller-platform.service restarting") echo "platform-run-$CLOCK" ;;
          "torngat-controller-platform.service inactive" | "torngat-controller-platform.service missing") echo ;;
          "torngat-controller-tenant.service active") echo tenant-run ;;
          "torngat-controller-tenant.service restarting") echo "tenant-run-$CLOCK" ;;
          "torngat-controller-tenant.service inactive" | "torngat-controller-tenant.service missing") echo ;;
          "torngat-formulas.service active") echo formulas-run ;;
          "torngat-formulas.service restarting") echo "formulas-run-$CLOCK" ;;
          *) echo "unexpected unit $u" >&2; return 2 ;;
        esac
      done ;;
    *) echo "unexpected systemctl $*" >&2; return 2 ;;
  esac
}
# The device of / (254:1, dm-1 under $T/sys/dev/block) and the root's table (TABLE: keyring, inline
# or none). The agent's main process is 4242 (systemctl show -P MainPID): its AppArmor label is
# $T/proc/4242/attr/apparmor/current.
mountpoint() { [ "$*" = "-d /" ] && echo 254:1; }
dmsetup() {
  [ "$*" = "table root" ] || { echo "unexpected dmsetup $*" >&2; return 2; }
  case ${TABLE:-keyring} in
    keyring) echo '0 2048 crypt aes-xts-plain64 :64:logon:cryptsetup:ab-d0 0 252:2 32768' ;;
    inline) echo "0 2048 crypt aes-xts-plain64 $(printf '0%.0s' {1..128}) 0 252:2 32768" ;;
    none) return 1 ;;
  esac
}
# The clock: 5 s a pause; after 20 pauses (100 s) the wait gives up, unhealthy.
uptime_s() { echo "$CLOCK"; }
pause() { CLOCK=$((CLOCK + 5)); ((CLOCK < 100)) || exit 3; }
waits() { (CLOCK=0; healthy_for_30s); echo $?; }
# When it was healthy, in seconds (nothing if never).
healthy_at() { (CLOCK=0; healthy_for_30s && echo "$CLOCK"); }

mkdir -p "$T/run/torngat" "$T/var/lib/torngat" "$T/usr/lib/extension-release.d"
# The formula program's socket, as a run of it that got to serve left it, and that of its unit for conditions.
socket=$T/run/torngat-formulas/s conditions_socket=$T/run/torngat-formulas-conditions/s
served() { python3 -I -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "${1:-$socket}"; }
mkdir "$T/run/torngat-formulas" "$T/run/torngat-formulas-conditions"
served
served "$conditions_socket"
touch "$T/usr/lib/extension-release.d/extension-release.torngat-platform"
# The node's hardening as a hardened kernel shows it (#144 step 1).
mkdir -p "$T/proc/sys/kernel/yama" "$T/sys/kernel/security"
# The agent's six AppArmor profiles (#144 step 1, S1-9b), as the kernel lists them.
six="torngat-agent torngat-agent-lvm torngat-agent-cryptsetup torngat-agent-zfs torngat-agent-ip torngat-agent-nft"
loaded() { # MODE: the six in that mode
  local p
  for p in $six; do echo "$p ($1)"; done >"$T/sys/kernel/security/apparmor/profiles"
}
hardened() {
  echo 3 >"$T/proc/sys/kernel/yama/ptrace_scope"
  echo 'none integrity [confidentiality]' >"$T/sys/kernel/security/lockdown"
  printf 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n' >"$T/proc/swaps"
  # AppArmor on, the six in enforce, the root device's rule naming dm-1 (the device of /), the root's
  # key a keyring reference, the agent under its profile; a release image (no probe profile).
  mkdir -p "$T/sys/module/apparmor/parameters" "$T/sys/kernel/security/apparmor" "$T/run/torngat-apparmor" \
    "$T/sys/dev/block" "$T/proc/4242/attr/apparmor"
  echo Y >"$T/sys/module/apparmor/parameters/enabled"
  loaded enforce
  printf 'deny /dev/dm-1 rwklmx,  # 254:1\n' >"$T/run/torngat-apparmor/root-device"
  ln -sfn ../../devices/virtual/block/dm-1 "$T/sys/dev/block/254:1"
  TABLE=keyring
  echo 'torngat-agent (enforce)' >"$T/proc/4242/attr/apparmor/current"
  rm -rf "$T/usr/lib/torngat/apparmor-dev.d"
}
reset() { rm -f "$T/run/torngat/ready" "$T/var/lib/torngat/node.json"; ACTIVE=yes; FAILED=no; CTL=active; SERVE=active; SCHEDULE=active; hardened; }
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

# AppArmor (#144 step 1, S1-9b): each condition missing is never healthy, joined or not; complain mode
# is never accepted (owner's decision Q164 a), nor a profile the image does not ship (Q177 a).
aa_off="AppArmor to be enabled" aa_six="the agent's profiles to be loaded in enforce mode"
aa_other="no AppArmor profile but the agent's to be loaded" aa_rule="the root device's rule to name the root"
aa_key="the root's key to be a keyring reference" aa_agent="torngatd to run under its profile"
# The platform extension merged again (the case above removed it).
touch "$T/usr/lib/extension-release.d/extension-release.torngat-platform"
for joined in no yes; do
  aa_case() { reset; [ $joined = no ] || touch "$T/var/lib/torngat/node.json" "$T/run/torngat/ready"; }
  aa_case; echo N >"$T/sys/module/apparmor/parameters/enabled"
  report "$aa_off" "$(waiting_for)" "joined $joined, AppArmor off: not healthy"
  aa_case; rm "$T/sys/module/apparmor/parameters/enabled"
  report "$aa_off" "$(waiting_for)" "joined $joined, no AppArmor module: not healthy"
  for p in $six; do
    aa_case; sed -i "/^$p (enforce)\$/d" "$T/sys/kernel/security/apparmor/profiles"
    report "$aa_six" "$(waiting_for)" "joined $joined, $p not loaded: not healthy"
  done
  aa_case; sed -i 's/^torngat-agent-zfs (enforce)$/torngat-agent-zfs (complain)/' "$T/sys/kernel/security/apparmor/profiles"
  report "$aa_six" "$(waiting_for)" "joined $joined, one profile in complain mode: not healthy"
  aa_case; loaded complain
  report "$aa_six" "$(waiting_for)" "joined $joined, the six in complain mode (the dev switch): not healthy"
  aa_case; rm "$T/sys/kernel/security/apparmor/profiles"
  report "$aa_six" "$(waiting_for)" "joined $joined, no profile list: not healthy"
  aa_case; echo '/usr/bin/x (enforce)' >>"$T/sys/kernel/security/apparmor/profiles"
  report "$aa_other" "$(waiting_for)" "joined $joined, a seventh profile loaded: not healthy"
  aa_case; echo 'torngat-agent-probe (enforce)' >>"$T/sys/kernel/security/apparmor/profiles"
  report "$aa_other" "$(waiting_for)" "joined $joined, the probe profile in a release image: not healthy"
  aa_case; mkdir -p "$T/usr/lib/torngat/apparmor-dev.d"; touch "$T/usr/lib/torngat/apparmor-dev.d/torngat-agent-probe"
  echo 'torngat-agent-probe (enforce)' >>"$T/sys/kernel/security/apparmor/profiles"
  report "" "$(waiting_for)" "joined $joined, the probe profile in a dev image: healthy"
  echo 'other (complain)' >>"$T/sys/kernel/security/apparmor/profiles"
  report "$aa_other" "$(waiting_for)" "joined $joined, the probe and another profile in a dev image: not healthy"
  aa_case; rm "$T/run/torngat-apparmor/root-device"
  report "$aa_rule" "$(waiting_for)" "joined $joined, no root device rule: not healthy"
  aa_case; printf 'deny /dev/dm-10 rwklmx,  # 254:10\n' >"$T/run/torngat-apparmor/root-device"
  report "$aa_rule" "$(waiting_for)" "joined $joined, the rule names another device: not healthy"
  aa_case; printf 'deny /dev/dm-1 rwklmx,  # 254:1\ndeny /dev/dm-1 r,\n' >"$T/run/torngat-apparmor/root-device"
  report "$aa_rule" "$(waiting_for)" "joined $joined, a second line in the rule: not healthy"
  aa_case; ln -sfn ../../devices/virtual/block/dm-10 "$T/sys/dev/block/254:1"
  report "$aa_rule" "$(waiting_for)" "joined $joined, / on another node than the rule's: not healthy"
  aa_case; TABLE=inline
  report "$aa_key" "$(waiting_for)" "joined $joined, the root's key inline in its table: not healthy"
  aa_case; TABLE=none
  report "$aa_key" "$(waiting_for)" "joined $joined, no table for the root: not healthy"
done
reset
report "" "$(waiting_for)" "not joined, AppArmor good, the agent not running: healthy"
reset; touch "$T/var/lib/torngat/node.json" "$T/run/torngat/ready"
echo unconfined >"$T/proc/4242/attr/apparmor/current"
report "$aa_agent" "$(waiting_for)" "joined, the agent unconfined: not healthy"
echo 'torngat-agent (complain)' >"$T/proc/4242/attr/apparmor/current"
report "$aa_agent" "$(waiting_for)" "joined, the agent in complain mode: not healthy"
rm "$T/proc/4242/attr/apparmor/current"
report "$aa_agent" "$(waiting_for)" "joined, the agent's label unreadable: not healthy"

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
# Its serving program too (#144 S2-6f), whichever kind of member it is.
SERVE=inactive
report "torngat-controller-serve to be active" "$(waiting_for)" "member, serving program not active: not healthy"
report 3 "$(waits)" "member, serving program not active: never healthy"
SERVE=restarting
report "" "$(waiting_for)" "member, serving program active at the sample: nothing waited for"
report 3 "$(waits)" "member, serving program active but restarting: never healthy"
SERVE=active
report 0 "$(waits)" "member, both programs stable for 30 s: healthy"
# Its scheduling program too (#144 S2-8d), whichever kind of member it is.
SCHEDULE=inactive
report "torngat-controller-schedule to be active" "$(waiting_for)" "member, scheduling program not active: not healthy"
report 3 "$(waits)" "member, scheduling program not active: never healthy"
SCHEDULE=restarting
report "" "$(waiting_for)" "member, scheduling program active at the sample: nothing waited for"
report 3 "$(waits)" "member, scheduling program active but restarting: never healthy"
SCHEDULE=active
report 0 "$(waits)" "member, the three programs stable for 30 s: healthy"
# The customers' program too (#571), whichever kind of member it is.
TENANT=inactive
report "torngat-controller-tenant to be active" "$(waiting_for)" "member, customers' program not active: not healthy"
report 3 "$(waits)" "member, customers' program not active: never healthy"
TENANT=restarting
report "" "$(waiting_for)" "member, customers' program active at the sample: nothing waited for"
report 3 "$(waits)" "member, customers' program active but restarting: never healthy"
# The platform extension from before that program: this image is installed first.
TENANT=missing
report 0 "$(waits)" "member, an extension without the customers' program: healthy"
TENANT=active
report 0 "$(waits)" "member, the four programs stable for 30 s: healthy"
# The operators' program too (#571), whichever kind of member it is, where the extension has it.
PLATFORM=inactive
report "torngat-controller-platform to be active" "$(waiting_for)" "member, operators' program not active: not healthy"
report 3 "$(waits)" "member, operators' program not active: never healthy"
PLATFORM=restarting
report "" "$(waiting_for)" "member, operators' program active at the sample: nothing waited for"
report 3 "$(waits)" "member, operators' program active but restarting: never healthy"
PLATFORM=missing
report 0 "$(waits)" "member, an extension without the operators' program: healthy"
PLATFORM=active
report 0 "$(waits)" "member, the five programs stable for 30 s: healthy"
# The formula program too (#561), where the extension has it; its restarts do not count.
FORMULAS=inactive
report "torngat-formulas to be active" "$(waiting_for)" "member, formula program not active: not healthy"
report 3 "$(waits)" "member, formula program not active: never healthy"
FORMULAS=restarting
report 0 "$(waits)" "member, formula program active but ended again and again by a formula: healthy"
# One that never comes to run is not taken for one that runs. A sample between two runs does not start
# the 30 s anew (Q803 b), and it must be active at the last one.
FORMULAS=activating
report 3 "$(waits)" "member, formula program started again at every sample: never healthy"
FORMULAS=seldom
report 0 "$(waits)" "member, formula program between two runs at one sample in five: healthy"
report 30 "$(healthy_at)" "member, formula program between two runs at one sample in five: no later than without"
FORMULAS=last
report 35 "$(healthy_at)" "member, formula program between two runs at the last look: waits"
FORMULAS=ended
report 3 "$(waits)" "member, formula program active at the first sample only: never healthy"
# One that ends at each start is active at every sample, and never makes its socket.
rm "$socket"
for FORMULAS in active restarting; do
  report "torngat-formulas to be active" "$(waiting_for)" "member, formula program $FORMULAS without its socket: not healthy"
  report 3 "$(waits)" "member, formula program $FORMULAS and never a socket: never healthy"
done
touch "$socket"
report 3 "$(waits)" "member, a file in the place of the formula program's socket: never healthy"
rm "$socket"
served
report 0 "$(waits)" "member, formula program restarting, its socket made: healthy"
# The other programs' runs count on beside it, also one that began while it was not active.
FORMULAS=seldom CTL=again
report 55 "$(healthy_at)" "member, controller program restarted while the formula program was not active: 30 s anew"
CTL=restarting
report 3 "$(waits)" "member, controller program restarting, formula program between two runs: never healthy"
CTL=inactive
report 3 "$(waits)" "member, controller program not active, formula program between two runs: never healthy"
CTL=active
FORMULAS=missing
report 0 "$(waits)" "member, an extension without the formula program: healthy"
FORMULAS=active
# Its unit for conditions (#559): by the same rules, and each of the two for itself.
CONDITIONS=inactive
report "torngat-formulas-conditions to be active" "$(waiting_for)" "member, the unit for conditions not active: not healthy"
report 3 "$(waits)" "member, the unit for conditions not active: never healthy"
CONDITIONS=restarting
report 0 "$(waits)" "member, the unit for conditions active but ended again and again by a formula: healthy"
CONDITIONS=activating
report 3 "$(waits)" "member, the unit for conditions started again at every sample: never healthy"
CONDITIONS=seldom
report 30 "$(healthy_at)" "member, the unit for conditions between two runs at one sample in five: no later than without"
CONDITIONS=last
report 35 "$(healthy_at)" "member, the unit for conditions between two runs at the last look: waits"
FORMULAS=seldom CONDITIONS=last
report 35 "$(healthy_at)" "member, each of the two between two runs at another look: waits for the last look alone"
FORMULAS=active CONDITIONS=ended
report 3 "$(waits)" "member, the unit for conditions active at the first sample only: never healthy"
rm "$conditions_socket"
for CONDITIONS in active restarting; do
  report "torngat-formulas-conditions to be active" "$(waiting_for)" "member, the unit for conditions $CONDITIONS without its socket, the first unit's there: not healthy"
  report 3 "$(waits)" "member, the unit for conditions $CONDITIONS at the two looks, never a socket: never healthy"
done
served "$conditions_socket"
report 0 "$(waits)" "member, the unit for conditions restarting, its socket made: healthy"
CONDITIONS=seldom CTL=again
report 55 "$(healthy_at)" "member, controller program restarted while the unit for conditions was not active: 30 s anew"
CTL=active CONDITIONS=missing
report 0 "$(waits)" "member, an extension from before the unit for conditions: healthy"
CONDITIONS=active
ACTIVE=no
report 3 "$(waits)" "member, services down: never healthy"
# A node without a section: no program of the five runs.
reset; touch "$T/var/lib/torngat/node.json" "$T/run/torngat/ready"; CTL=inactive SERVE=inactive SCHEDULE=inactive PLATFORM=inactive TENANT=inactive FORMULAS=inactive CONDITIONS=inactive
report "" "$(waiting_for)" "no section, controller program inactive: healthy"
report 0 "$(waits)" "no section, controller program inactive for 30 s: healthy"

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
