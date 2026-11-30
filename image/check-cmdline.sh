#!/usr/bin/env bash
# Checks the signed command line of a UKI (build.sh runs it on each UKI it built).
#
#   image/check-cmdline.sh dev|release NAME <CMDLINE
#
# - One root=, and it is /dev/mapper/root; partitions and credentials are never found by type or
#   imported (systemd.gpt_auto=no, systemd.import_credentials=no, rd.fstab=no).
# - One panic=, and it is panic=30: a kernel that panics reboots, and a trial boot falls back.
# - No test switch (torngat.test.*) in a release build: they are for --dev images only.
# NAME is only for the messages. Tested by scripts/test-image-keys.sh (the "command line, ..." cases).
set -euo pipefail
die() { echo "check-cmdline.sh: $*" >&2; exit 1; }
[ $# = 2 ] && [[ $1 == dev || $1 == release ]] || die "usage: check-cmdline.sh dev|release NAME <CMDLINE"
mode=$1 name=$2
cmdline=" $(cat) "
[ "$(grep -o ' root=' <<<"$cmdline" | wc -l)" = 1 ] || die "$name must have one root="
[ "$(grep -o ' panic=' <<<"$cmdline" | wc -l)" = 1 ] || die "$name must have one panic="
[ "$mode" = dev ] || [[ $cmdline != *" torngat.test."* ]] || die "a torngat.test. option in the command line of $name"
for o in root=/dev/mapper/root systemd.gpt_auto=no systemd.import_credentials=no rd.fstab=no panic=30; do
  [[ $cmdline == *" $o "* ]] || die "no $o in the command line of $name"
done
