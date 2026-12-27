#!/usr/bin/env bash
# The image jobs of the release workflow, as root in the Debian 13 container:
#
#   scripts/release/build-image.sh --torngatd PATH --formulas PATH --pages TAR --out DIR          (a release: the release keys)
#   scripts/release/build-image.sh --torngatd PATH --formulas PATH --pages TAR --out DIR --dev    (a dry run: throwaway keys)
#
# Both programs (#561) and the pages of the web interface (#558) are required.
#
# A release takes the two release keys from the environment variables RELEASE_SIGNING_KEY and
# RELEASE_PCR_KEY (each the key file in base64, docs/RELEASING.md) and stops if either is
# missing, empty or not base64; it never makes a key.
# - The first thing the script does, before it starts any program, is copy both into shell
#   variables that are not exported and remove them from its environment: no program it starts
#   (image/build.sh, mkosi, or any other) gets them in its environment. The environment block this
#   process started with (/proc/PID/environ, readable by root and its own user) still holds them,
#   as does that of the workflow step's shell that started it.
# - Each key is decoded from its shell variable by base64 reading standard input (fed by printf, a
#   shell builtin), so it is in no command line, into a new private directory in memory (tmpfs,
#   mode 700, root's, files 600), next to the pinned certificates of image/release/.
# - The directory is removed when this script exits, also on failure and on HUP, INT or TERM (not
#   on KILL; it is in the container's memory, which goes with the container).
# image/build.sh then builds and signs as a release build (no --dev, no --zfs), with its own key
# checks (pins included) before it signs anything.
# A dry run (--dev) refuses to run if either variable is set at all; image/build.sh --dev makes
# throwaway pairs in the directory.
#
# DIR gets the platform extension, and the host image only if ATTACH_HOST_IMAGE is yes (lib.sh).
# Tested by scripts/test-release-workflow.sh.
set -euo pipefail
keys_given=${RELEASE_SIGNING_KEY+set}${RELEASE_PCR_KEY+set}
signing_b64=${RELEASE_SIGNING_KEY-} pcr_b64=${RELEASE_PCR_KEY-}
unset RELEASE_SIGNING_KEY RELEASE_PCR_KEY
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
dev= bin= formulas= pages= out=
while [ $# -gt 0 ]; do
  case $1 in
    --torngatd) bin=${2:-}; shift 2 ;;
    --formulas) formulas=${2:-}; shift 2 ;;
    --pages) pages=${2:-}; shift 2 ;;
    --out) out=${2:-}; shift 2 ;;
    --dev) dev=1; shift ;;
    *) die "unknown argument $1" ;;
  esac
done
[ -n "$bin" ] && [ -n "$formulas" ] && [ -n "$pages" ] && [ -n "$out" ] ||
  die "usage: build-image.sh --torngatd PATH --formulas PATH --pages TAR --out DIR [--dev]"
# Checked first: a wrong value must not cost a build.
attach=no
attach_host_image && attach=yes
if [ -n "$dev" ]; then
  [ -z "$keys_given" ] || die "a --dev build must not get the release keys"
fi
[ "$(id -u)" = 0 ] || die "run as root (image/build.sh needs it)"
version=$(workspace_version)

umask 077
keys=$(mktemp -d -p /dev/shm torngat-keys.XXXXXXXX)
trap 'rm -rf -- "$keys"' EXIT
trap 'exit 1' HUP INT TERM
[ "$(stat -f -c %T "$keys")" = tmpfs ] || die "$keys is not in memory (tmpfs)"
# decode NAME SHELL-VARIABLE FILE: the key given as NAME, base64 in SHELL-VARIABLE, into the key
# directory.
decode() {
  [ -n "${!2}" ] || die "$1 is not set or empty: a release build needs both release keys"
  printf '%s' "${!2}" | base64 -d >"$keys/$3" 2>/dev/null || die "$1 is not valid base64"
  [ -s "$keys/$3" ] || die "$1 decodes to nothing"
}
args=(--torngatd "$bin" --formulas "$formulas" --pages "$pages" --keys "$keys")
if [ -n "$dev" ]; then
  args+=(--dev)
else
  decode RELEASE_SIGNING_KEY signing_b64 signing.key
  decode RELEASE_PCR_KEY pcr_b64 pcr.key
  install -m 0644 "$repo/image/release/signing.crt" "$repo/image/release/pcr.crt" "$keys/"
fi
"$repo/image/build.sh" "${args[@]}"

mkdir -p "$out"
mv "$repo/image/out/torngat-platform_$version.raw" "$out/"
if [ "$attach" = yes ]; then
  mv "$repo/image/out/torngat_$version.raw" "$out/"
else
  echo "build-image.sh: the host image is built and signed, and not attached (ATTACH_HOST_IMAGE=no)" >&2
fi
give_files image "$out"
