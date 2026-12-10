#!/usr/bin/env bash
# Table test for what the image's boot check waits for (waiting_for in
# image/mkosi.extra/usr/lib/torngat/boot-check): on a node that has joined, the ready marker that
# torngatd writes after its first completed comparison with its controller; on a node that has not, nothing of it. It runs the script's
# own function (extracted, with its paths moved under a temporary tree and systemctl replaced).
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

body=$(sed -n '/^waiting_for() {/,/^}/p' "$script")
[ -n "$body" ] || { echo "FAIL  no waiting_for in $script"; exit 1; }
moved=$(sed -e "s|/run/torngat|$T/run/torngat|g" -e "s|/var/lib/torngat|$T/var/lib/torngat|g" \
  -e "s|/usr/lib/extension-release.d|$T/usr/lib/extension-release.d|g" <<<"$body")
# Every absolute path it looks at is moved: the test must never look at this machine's.
stray=$(grep -vE '^[[:space:]]*#' <<<"$moved" | grep -oE '(^|[ "(])/(run|var|usr|etc)/[^ ")]*' | grep -v "$T" || true)
report "" "$stray" "every path waiting_for looks at is moved under the test tree"
eval "$moved"
# Every unit active, or none; is-failed: only torngat-controller, when FAILED=yes.
systemctl() {
  case "$2" in
    is-failed) [ "${FAILED:-no}" = yes ] && [ "$3" = torngat-controller.service ] ;;
    *) [ "${ACTIVE:-yes}" = yes ] ;;
  esac
}

mkdir -p "$T/run/torngat" "$T/var/lib/torngat" "$T/usr/lib/extension-release.d"
touch "$T/usr/lib/extension-release.d/extension-release.torngat-platform"
reset() { rm -f "$T/run/torngat/ready" "$T/var/lib/torngat/node.json"; ACTIVE=yes; FAILED=no; }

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

echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
