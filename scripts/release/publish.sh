#!/usr/bin/env bash
# The publish job of the release workflow, on a version tag only:
#
#   scripts/release/publish.sh DIST
#
# DIST/binaries/ and DIST/image/ hold what the binaries and image jobs made. Makes a draft GitHub
# release for the tag, "Torngat <version> (<name>)", with the version's section of CHANGELOG.md as
# its text, and attaches the CLI, the platform extension and DIST/SHA256SUMS (their SHA-256, as
# sha256sum prints them). The host image only if ATTACH_HOST_IMAGE is yes, and if it is no a host
# image in DIST stops it: the two jobs must agree. The owner reads the draft and publishes it.
# A rerun after a failed attempt takes the draft that attempt left: its title and text are set
# again and the files replaced (--clobber). A release for the tag that is published already is
# never touched: that stops it (a mistake in a published release is a new revision).
# Needs gh, logged in with GH_TOKEN. Tested by scripts/test-release-workflow.sh.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
[ $# = 1 ] || die "usage: publish.sh DIST"
dist=$1
[ "$(release_mode)" = release ] || die "only a version tag is published"
version=$(workspace_version)
name=$(release_name)
tag=v$version
[ "${GITHUB_REF_NAME:-}" = "$tag" ] || die "the tag is not $tag: '${GITHUB_REF_NAME:-}'"
files=("$dist/binaries/torngat_${version}_x86_64-linux-musl" "$dist/image/torngat-platform_$version.raw")
host=$dist/image/torngat_$version.raw
if attach_host_image; then
  files+=("$host")
elif [ -e "$host" ]; then
  die "$host is there, but ATTACH_HOST_IMAGE is no"
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for f in "${files[@]}"; do
  [ -f "$f" ] || die "missing $f"
  sum=$(sha256sum <"$f")
  printf '%s  %s\n' "${sum%% *}" "${f##*/}"
done >"$dist/SHA256SUMS"
"$repo/scripts/release/changelog.sh" "$version" >"$tmp/notes"
text=(--title "Torngat $version ($name)" --notes-file "$tmp/notes")
if draft=$(gh release view "$tag" --json isDraft --jq .isDraft 2>/dev/null); then
  [ "$draft" = true ] ||
    die "a published release for $tag exists already and is never changed: release a new revision"
  gh release edit "$tag" "${text[@]}"
else
  gh release create "$tag" --draft --verify-tag "${text[@]}"
fi
gh release upload "$tag" --clobber "${files[@]}" "$dist/SHA256SUMS"
