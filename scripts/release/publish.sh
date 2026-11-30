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
# again and the files replaced (--clobber). It takes it only if github-actions[bot] made it and
# every file already on it has one of the names this run attaches; any other draft stops it, for
# the owner to inspect and delete. A release for the tag that is published already is never
# touched: that stops it too (a mistake in a published release is a new revision). It never makes
# a second draft. If gh cannot read the release for any reason other than "release not found"
# (gh's message for a tag without a release), it stops and shows gh's error.
# SHA256SUMS is printed to the log, for the owner to compare with the draft's.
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
echo "publish.sh: SHA256SUMS of $tag:"
cat "$dist/SHA256SUMS"
"$repo/scripts/release/changelog.sh" "$version" >"$tmp/notes"
text=(--title "Torngat $version ($name)" --notes-file "$tmp/notes")
# One line each: draft or not, who made it, then the name of every file on it.
if found=$(gh release view "$tag" --json isDraft,author,assets --jq '.isDraft, .author.login, .assets[].name' 2>"$tmp/err"); then
  mapfile -t found <<<"$found"
  [ "${found[0]}" = true ] ||
    die "a published release for $tag exists already and is never changed: release a new revision"
  inspect="inspect the draft release $tag on GitHub and delete it, then run the workflow again"
  [ "${found[1]:-}" = 'github-actions[bot]' ] ||
    die "the draft release $tag was made by '${found[1]:-}', not by this workflow: $inspect"
  for a in "${found[@]:2}"; do
    [ -n "$a" ] || continue
    known=
    for f in "${files[@]}" "$dist/SHA256SUMS"; do [ "$a" != "${f##*/}" ] || known=1; done
    [ -n "$known" ] || die "the draft release $tag has a file this workflow does not attach, '$a': $inspect"
  done
  gh release edit "$tag" "${text[@]}"
elif [ "$(cat "$tmp/err")" = "release not found" ]; then
  gh release create "$tag" --draft --verify-tag "${text[@]}"
else
  cat "$tmp/err" >&2
  die "cannot read the release for $tag (gh's error above)"
fi
gh release upload "$tag" --clobber "${files[@]}" "$dist/SHA256SUMS"
