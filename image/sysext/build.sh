#!/usr/bin/env bash
# Builds the signed `torngat-platform` system extension: torngatd plus its systemd units and its
# AppArmor profiles, and the formula program (formulas/, #561). Needs systemd-repart, readelf (binutils)
# and apparmor_parser (Debian's apparmor package).
#
#   sysext/build.sh --torngatd PATH [--formulas PATH] --version V --key KEY --cert CERT [--out DIR]
#
# Without --formulas the extension has neither the formula program nor its two units, and says so here: a
# node with it runs as before.
#
# Output: DIR/torngat-platform_V.raw, an erofs image with dm-verity whose root hash is signed with
# KEY. Hosts merge it only if CERT is in their /usr/lib/verity.d. Install it on a host as
# /var/lib/extensions/torngat-platform.raw (the file name must match the extension name).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$here/../out
formulas=
while [ $# -gt 0 ]; do
  case $1 in
    --torngatd) bin=$2; shift 2 ;;
    --formulas) formulas=$2; shift 2 ;;
    --version) version=$2; shift 2 ;;
    --key) key=$2; shift 2 ;;
    --cert) cert=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    *) echo "sysext/build.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
: "${bin:?--torngatd is required}" "${version:?--version is required}"
: "${key:?--key is required}" "${cert:?--cert is required}"
case $version in
  *[!A-Za-z0-9.~^+-]* | '') echo "sysext/build.sh: bad version $version" >&2; exit 2 ;;
esac

tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
cp -a "$here/tree/." "$tree/"
install -D -s -m 0755 "$bin" "$tree/usr/bin/torngatd"
if [ -n "$formulas" ]; then
  # Static, or it is not the program that scripts/formulas-check.sh checks.
  headers=$(LC_ALL=C readelf -lW "$formulas") && ! grep -qE 'INTERP|DYNAMIC' <<<"$headers" ||
    { echo "sysext/build.sh: $formulas is not a static program" >&2; exit 1; }
  install -D -m 0755 "$formulas" "$tree/usr/bin/torngat-formulas"
  # The licences of what it is built from go with it. Go's own library has that of golang.org/x/exp.
  mkdir -p "$tree/usr/share/doc/torngat-formulas"
  (cd "$here/../../formulas/vendor" && find . -type f \( -name LICENSE -o -name NOTICE -o -name PATENTS \) \
    -exec cp --parents -t "$tree/usr/share/doc/torngat-formulas" {} +)
else
  rm "$tree"/usr/lib/systemd/system/torngat-formulas{,-conditions}.service
  echo "sysext/build.sh: WITHOUT the formula program (no --formulas): no custom limit and no condition can be checked on a node with this extension" >&2
fi
mkdir -p "$tree/usr/lib/extension-release.d"
# Built against Debian 13's libraries: only merge on a Debian 13 host.
cat > "$tree/usr/lib/extension-release.d/extension-release.torngat-platform" <<EOR
ID=debian
VERSION_ID=13
ARCHITECTURE=x86-64
SYSEXT_SCOPE=system
SYSEXT_ID=torngat-platform
SYSEXT_VERSION_ID=$version
EXTENSION_RELOAD_MANAGER=1
EOR

# The agent's AppArmor profiles parse and compile as the node's loader compiles them (#144 step 1,
# S1-9b, owner's decision Q145 a): an extension whose profiles would not load is not built.
"$here/check-profiles.sh" "$tree/usr/lib/torngat/apparmor.d" >&2

mkdir -p "$out"
img=$out/torngat-platform_$version.raw
rm -f "$img"
systemd-repart --make-ddi=sysext --copy-source="$tree" --empty=create --size=auto --seed=random \
  --private-key="$key" --certificate="$cert" --dry-run=no "$img" >&2
echo "$img"
