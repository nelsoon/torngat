#!/usr/bin/env bash
# Builds the signed `torngat-platform` system extension: torngatd plus its systemd units and its
# AppArmor profiles, the formula program (formulas/, #561) and the pages of the web interface (web/,
# #558). Needs systemd-repart, readelf (binutils) and apparmor_parser (Debian's apparmor package).
#
#   sysext/build.sh --torngatd PATH --formulas PATH [--pages TAR] --version V --key KEY --cert CERT [--out DIR]
#
# Refused without the formula program: a controller with this extension would refuse every create and
# change that a customer's custom constraint is about. TAR is what scripts/release/build-pages.sh makes; without
# it the web program stays inactive (a development build: image/build.sh asks for it for a release).
#
# Output: DIR/torngat-platform_V.raw, an erofs image with dm-verity whose root hash is signed with
# KEY. Hosts merge it only if CERT is in their /usr/lib/verity.d. Install it on a host as
# /var/lib/extensions/torngat-platform.raw (the file name must match the extension name).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$here/../out
formulas= pages= # Not from the environment.
while [ $# -gt 0 ]; do
  case $1 in
    --torngatd) bin=$2; shift 2 ;;
    --formulas) formulas=$2; shift 2 ;;
    --pages) pages=$2; shift 2 ;;
    --version) version=$2; shift 2 ;;
    --key) key=$2; shift 2 ;;
    --cert) cert=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    *) echo "sysext/build.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
: "${bin:?--torngatd is required}" "${formulas:?--formulas is required (formulas/README.md)}"
: "${version:?--version is required}"
: "${key:?--key is required}" "${cert:?--cert is required}"
case $version in
  *[!A-Za-z0-9.~^+-]* | '') echo "sysext/build.sh: bad version $version" >&2; exit 2 ;;
esac

tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
cp -a "$here/tree/." "$tree/"
install -D -s -m 0755 "$bin" "$tree/usr/bin/torngatd"
# Static, or it is not the program that scripts/formulas-check.sh checks.
headers=$(LC_ALL=C readelf -lW "$formulas") && ! grep -qE 'INTERP|DYNAMIC' <<<"$headers" ||
  { echo "sysext/build.sh: $formulas is not a static program" >&2; exit 1; }
install -D -m 0755 "$formulas" "$tree/usr/bin/torngat-formulas"
# The licences of what it is built from go with it. Go's own library has that of golang.org/x/exp.
mkdir -p "$tree/usr/share/doc/torngat-formulas"
(cd "$here/../../formulas/vendor" && find . -type f \( -name LICENSE -o -name NOTICE -o -name PATENTS \) \
  -exec cp --parents -t "$tree/usr/share/doc/torngat-formulas" {} +)
# The pages: the files that torngatd web reads (crates/torngatd/src/web/files.rs) and no other. Which there
# are and the headers they get, the policy too, come from the repository and not from who built them.
if [ -n "$pages" ]; then
  web=$tree/usr/share/torngat/web
  mkdir -p "$web"
  tar -C "$web" --no-same-owner --no-same-permissions -xf "$pages"
  other=$(cd "$web" && find . -mindepth 1 ! -type d ! \( -type f -regextype posix-extended -regex \
    '\./(licences/(sign-in|application)\.md|sign-in/(sign-in|sso)\.html|application/index\.html|(sign-in|application)/assets/[A-Za-z0-9_.-]+-[A-Za-z0-9_-]{8}\.(js|css|svg|png|woff2))' \))
  [ -z "$other" ] || { echo "sysext/build.sh: $pages has files that are no part of the pages: $other" >&2; exit 1; }
  for f in {licences/sign-in,licences/application}.md sign-in/{sign-in,sso}.html application/index.html; do
    [ -f "$web/$f" ] || { echo "sysext/build.sh: $pages has no $f" >&2; exit 1; }
  done
  cp "$here/../../web/sites.json" "$web/"
  mkdir -p "$tree/usr/share/doc"
  mv "$web/licences" "$tree/usr/share/doc/torngat-pages"
else
  echo "sysext/build.sh: without the pages of the web interface (--pages)" >&2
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

# Modes that do not depend on the umask here (a release is built under 077) nor on the checkout's: /usr of a
# node gets them, and the programs that read these files are not root.
chmod -R u=rwX,go=rX "$tree"

# The agent's AppArmor profiles parse and compile as the node's loader compiles them (#144 step 1,
# S1-9b, owner's decision Q145 a): an extension whose profiles would not load is not built.
"$here/check-profiles.sh" "$tree/usr/lib/torngat/apparmor.d" >&2

mkdir -p "$out"
img=$out/torngat-platform_$version.raw
rm -f "$img"
systemd-repart --make-ddi=sysext --copy-source="$tree" --empty=create --size=auto --seed=random \
  --private-key="$key" --certificate="$cert" --dry-run=no "$img" >&2
echo "$img"
