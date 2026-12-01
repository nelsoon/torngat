#!/usr/bin/env bash
# Checks the signed command line of a UKI (build.sh runs it on each UKI it built).
#
#   image/check-cmdline.sh dev|release NAME <CMDLINE   (the UKI's .cmdline section as it is)
#
# - One root=, and it is /dev/mapper/root; partitions and credentials are never found by type or
#   imported (systemd.gpt_auto=no, systemd.import_credentials=no, rd.fstab=no).
# - One panic=, and it is panic=30: a kernel that panics reboots, and a trial boot falls back.
# - No test switch (torngat.test.*) in a release build: they are for --dev images only.
# - No sysctl. or sysctl/ option at all (the image has none): sysctl.kernel.panic= sets what panic=
#   does, in more spellings than are worth listing (.. or /./ in the path, /proc/sys/...).
# Only these options are checked: this is not an allowlist of the command line. The others (usrhash=,
# mount.usr=, systemd.verity=, systemd.unit=, init=, rdinit= and the like) rely on the command line
# being the one built from mkosi.conf, signed in the UKI and measured in PCR 12.
# The line must be as mkosi and ukify write it: words of printable ASCII (0x21 to 0x7E), one space
# between two words, none before the first or after the last, then at most a newline, then at most
# one NUL (the section has one; the kernel stops at the first). Anything else is refused, since the
# kernel, systemd and this script do not split it the same way: a tab, a newline inside, \v, \f, \r
# and every other control byte (systemd 257 does not split on \v or \f, bash does), and every byte
# from 0x7F up (the kernel counts 0xA0 as a space). Also refused, which the kernel or systemd read
# otherwise: quotes (" and '; systemd removes both, and they join words), a backslash, and a word --
# (the kernel reads no option after it). The last value of an option wins, so every occurrence of an
# option above must have its value, in any of the spellings this check knows: with or without rd.
# (the initrd reads both), - or _ (the same to both), or alone (a boolean's yes). NAME is only for
# the messages. Tested by scripts/test-image-keys.sh (the "command line, ..." cases).
set -euo pipefail
export LC_ALL=C # [!-~] is bytes 0x21 to 0x7E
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
cmdline=${cmdline%$'\n'}
words_re='^[!-~]+( [!-~]+)*$'
[[ $cmdline =~ $words_re ]] ||
  die "the command line of $name is not words of printable ASCII one space apart"
[[ $cmdline != *[\"\'\\]* ]] || die "a quote or a backslash in the command line of $name"
IFS=' ' read -r -a words <<<"$cmdline"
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
  [[ $k != sysctl[./]* ]] || die "$w in the command line of $name: no sysctl option is allowed"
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
