#!/usr/bin/env bash
# The image jobs of the release workflow, as root in the Debian 13 container:
#
#   scripts/release/build-image.sh --torngatd PATH --out DIR          (a release: the release keys)
#   scripts/release/build-image.sh --torngatd PATH --out DIR --dev    (a dry run: throwaway keys)
#
# A release takes the two release keys from RELEASE_SIGNING_KEY and RELEASE_PCR_KEY (each the key
# file in base64, docs/admin/changes.md) and stops if either is missing or not base64; it never
# makes a key. The keys are written to a new private directory in memory (tmpfs, mode 700, root's),
# next to the pinned certificates of image/release/; the two variables are unset before anything
# else runs, the keys never go into an argument, and the directory is removed when this script
# ends, also on failure. image/build.sh then builds and signs as a release build (no --dev, no
# --zfs), with its own key checks (pins included) before it signs anything.
# A dry run (--dev) refuses to see either variable; image/build.sh --dev makes throwaway pairs in
# the directory.
#
# DIR gets the platform extension, and the host image only if ATTACH_HOST_IMAGE is yes (lib.sh).
# Tested by scripts/test-release-workflow.sh.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
dev= bin= out=
while [ $# -gt 0 ]; do
  case $1 in
    --torngatd) bin=${2:-}; shift 2 ;;
    --out) out=${2:-}; shift 2 ;;
    --dev) dev=1; shift ;;
    *) die "unknown argument $1" ;;
  esac
done
[ -n "$bin" ] && [ -n "$out" ] || die "usage: build-image.sh --torngatd PATH --out DIR [--dev]"
# Checked first: a wrong value must not cost a build.
attach=no
attach_host_image && attach=yes
if [ -n "$dev" ]; then
  [ -z "${RELEASE_SIGNING_KEY+set}${RELEASE_PCR_KEY+set}" ] || die "a --dev build must not get the release keys"
fi
[ "$(id -u)" = 0 ] || die "run as root (image/build.sh needs it)"
version=$(workspace_version)

umask 077
keys=$(mktemp -d -p /dev/shm torngat-keys.XXXXXXXX)
trap 'rm -rf -- "$keys"' EXIT
trap 'exit 1' HUP INT TERM
[ "$(stat -f -c %T "$keys")" = tmpfs ] || die "$keys is not in memory (tmpfs)"
# decode VARIABLE FILE: the variable's value, base64, into the key directory; given on standard
# input by a shell builtin, so it is in no command line.
decode() {
  [ -n "${!1:-}" ] || die "$1 is not set or empty: a release build needs both release keys"
  printf '%s' "${!1}" | base64 -d >"$keys/$2" 2>/dev/null || die "$1 is not valid base64"
  [ -s "$keys/$2" ] || die "$1 decodes to nothing"
}
args=(--torngatd "$bin" --keys "$keys")
if [ -n "$dev" ]; then
  args+=(--dev)
else
  decode RELEASE_SIGNING_KEY signing.key
  decode RELEASE_PCR_KEY pcr.key
  unset RELEASE_SIGNING_KEY RELEASE_PCR_KEY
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
