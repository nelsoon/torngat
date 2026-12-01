#!/usr/bin/env bash
# Checks the signed command line of a UKI (build.sh runs it on each UKI it built).
#
#   image/check-cmdline.sh dev|release NAME <CMDLINE
#
# - One root=, and it is /dev/mapper/root; partitions and credentials are never found by type or
#   imported (systemd.gpt_auto=no, systemd.import_credentials=no, rd.fstab=no).
# - One panic=, and it is panic=30: a kernel that panics reboots, and a trial boot falls back.
# - No test switch (torngat.test.*) in a release build: they are for --dev images only.
# Words are split as the kernel and systemd split them, on any whitespace. The last value of an option
# wins, so every occurrence of an option above must have its value, whatever its spelling: with or
# without rd. (the initrd reads both), - or _ (the same to both), or alone (a boolean's yes). Quotes,
# which would join words, are refused. NAME is only for the messages. Tested by
# scripts/test-image-keys.sh (the "command line, ..." cases).
set -euo pipefail
die() { echo "check-cmdline.sh: $*" >&2; exit 1; }
[ $# = 2 ] && [[ $1 == dev || $1 == release ]] || die "usage: check-cmdline.sh dev|release NAME <CMDLINE"
mode=$1 name=$2
cmdline=$(cat)
[[ $cmdline != *\"* ]] || die "a quote in the command line of $name"
IFS=$' \t\n\v\f\r' read -r -d '' -a words <<<"$cmdline" || true
required=(root=/dev/mapper/root systemd.gpt_auto=no systemd.import_credentials=no rd.fstab=no panic=30)
# Each option as both read it: - is _, without rd.
norm() { local k=${1//-/_}; echo "${k#rd.}"; }
declare -A want=() count=()
for o in "${required[@]}"; do want[$(norm "${o%%=*}")]=${o#*=}; done
for w in "${words[@]}"; do
  k=$(norm "${w%%=*}")
  [ "$mode" = dev ] || [[ $k != torngat.test.* ]] || die "a torngat.test. option in the command line of $name: $w"
  [ -n "$k" ] && [ -n "${want[$k]+set}" ] || continue
  # A word without = is a boolean's yes.
  [[ $w == *=* ]] && [ "${w#*=}" = "${want[$k]}" ] || die "$w in the command line of $name: only ${want[$k]} is allowed"
  count[$k]=$((${count[$k]:-0} + 1))
done
for o in "${required[@]}"; do
  printf '%s\n' "${words[@]}" | grep -qxF -- "$o" || die "no $o in the command line of $name"
done
for k in root panic; do
  [ "${count[$k]}" = 1 ] || die "$name must have one $k="
done
