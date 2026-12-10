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
fails=0
check() { # check LABEL WANT-FAIL BROKEN-TOOL ("" for none): the tool named exits 1, the others 0
  local label=$1 wantfail=$2 broken=$3 out status=0 t
  for t in swtpm_setup swtpm; do
    if [ "$t" = "$broken" ]; then printf '#!/bin/sh\nexit 1\n' >"$tmp/bin/$t"; else printf '#!/bin/sh\nexit 0\n' >"$tmp/bin/$t"; fi
  done
  chmod +x "$tmp"/bin/*
  out=$(PATH="$tmp/bin:$PATH" XDG_CONFIG_HOME="$tmp/cfg" SWTPM_PORT=$port scripts/swtpm.sh start 2>/dev/null) || status=$?
  if { [ "$wantfail" = no ] && [ "$status" = 0 ]; } || { [ "$wantfail" = yes ] && [ "$status" != 0 ] && [ -z "$out" ]; }; then
    echo "ok    $label"
  else
    echo "FAIL  $label: status $status, output '$out'" >&2
    fails=$((fails + 1))
  fi
}
check "start with working tools exits 0" no ""
check "a failing swtpm_setup fails the start, with no output" yes swtpm_setup
check "a failing swtpm fails the start, with no output" yes swtpm
[ "$fails" = 0 ]
