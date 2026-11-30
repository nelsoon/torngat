#!/usr/bin/env bash
# Checks the /usr of a built image, extracted in DIR (build.sh runs it once the image is built).
#
#   image/check-usr.sh dev|release DIR
#
# - The runtime watchdog is set (lib/systemd/system.conf.d/80-torngat.conf).
# - The switch that makes the boot check fail (torngat.test.boot-check=, see build.sh) is in a --dev
#   image, and in no file at all of a release image's /usr.
# Tested by scripts/test-image-keys.sh (the "usr check, ..." cases).
set -euo pipefail
die() { echo "check-usr.sh: $*" >&2; exit 1; }
[ $# = 2 ] && [[ $1 == dev || $1 == release ]] || die "usage: check-usr.sh dev|release DIR"
mode=$1 dir=$2
[ -d "$dir/lib/systemd" ] || die "$dir is not an extracted /usr"
grep -qx 'RuntimeWatchdogSec=[1-9][0-9]*[a-z]*' "$dir/lib/systemd/system.conf.d/80-torngat.conf" ||
  die "no runtime watchdog in /usr/lib/systemd/system.conf.d/80-torngat.conf"
# Every file, whatever its name or kind (links are not followed); 0 found, 1 not found, else an error.
found=0
grep -rqaF -- torngat.test.boot-check= "$dir" || found=$?
case $mode:$found in
  dev:0 | release:1) ;;
  dev:1) die "the boot check's test switch is missing from a --dev image" ;;
  release:0) die "the boot check's test switch is in a release image: $(grep -rlaF -- torngat.test.boot-check= "$dir" | head -3 | xargs)" ;;
  *) die "cannot search $dir" ;;
esac
echo "check-usr.sh: /usr is good for a $mode image"
