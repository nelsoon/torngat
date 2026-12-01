#!/usr/bin/env bash
# Checks the signed command line of a UKI (build.sh runs it on each UKI it built).
#
#   image/check-cmdline.sh dev|release NAME <CMDLINE   (the UKI's .cmdline section as it is)
#
# - One root=, and it is /dev/mapper/root; partitions and credentials are never found by type or
#   imported (systemd.gpt_auto=no, systemd.import_credentials=no, rd.fstab=no).
# - One panic=, and it is panic=30: a kernel that panics reboots, and a trial boot falls back.
# - No test switch (torngat.test.*) in a release build: they are for --dev images only.
# Only these options are checked: this is not an allowlist of the command line. The others (usrhash=,
# mount.usr=, systemd.verity=, systemd.unit=, init=, rdinit= and the like) rely on the command line
# being the one built from mkosi.conf, signed in the UKI and measured in PCR 12.
# Words are split on any whitespace. The last value of an option wins, so every occurrence of an
# option above must have its value, in any of the spellings this check knows: with or without rd.
# (the initrd reads both), - or _ (the same to both), or alone (a boolean's yes). What would make the
# kernel or systemd read a word otherwise is refused: quotes (" and '; systemd removes both, and
# they join words), a backslash, a word -- (the kernel reads no option after it), and a NUL but as
# the last byte (the kernel stops at the first one). NAME is only for the messages. Tested by
# scripts/test-image-keys.sh (the "command line, ..." cases).
set -euo pipefail
die() { echo "check-cmdline.sh: $*" >&2; exit 1; }
[ $# = 2 ] && [[ $1 == dev || $1 == release ]] || die "usage: check-cmdline.sh dev|release NAME <CMDLINE"
mode=$1 name=$2
nul= rest=
while IFS= read -r -d '' rest; do
  [ -z "$nul" ] && [ -n "$rest" ] || die "a NUL inside the command line of $name: the kernel would stop there"
  nul=$rest
done
[ -z "$nul" ] || [ -z "$rest" ] || die "a NUL inside the command line of $name: the kernel would stop there"
cmdline=$nul$rest
[[ $cmdline != *[\"\'\\]* ]] || die "a quote or a backslash in the command line of $name"
IFS=$' \t\n\v\f\r' read -r -d '' -a words <<<"$cmdline" || true
required=(root=/dev/mapper/root systemd.gpt_auto=no systemd.import_credentials=no rd.fstab=no panic=30)
# Each option as both read it: - is _, without rd.
norm() { local k=${1//-/_}; echo "${k#rd.}"; }
declare -A want=() count=() seen=()
for o in "${required[@]}"; do want[$(norm "${o%%=*}")]=${o#*=}; done
for w in "${words[@]}"; do
  [ "$w" != -- ] || die "-- in the command line of $name: the kernel reads no option after it"
  seen[$w]=1
  k=$(norm "${w%%=*}")
  [ "$mode" = dev ] || [[ $k != torngat.test.* ]] || die "a torngat.test. option in the command line of $name: $w"
  [ -n "$k" ] && [ -n "${want[$k]+set}" ] || continue
  # A word without = is a boolean's yes.
  [[ $w == *=* ]] && [ "${w#*=}" = "${want[$k]}" ] || die "$w in the command line of $name: only ${want[$k]} is allowed"
  count[$k]=$((${count[$k]:-0} + 1))
done
for o in "${required[@]}"; do
  [ -n "${seen[$o]+set}" ] || die "no $o in the command line of $name"
done
for k in root panic; do
  [ "${count[$k]}" = 1 ] || die "$name must have one $k="
done
