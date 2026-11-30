#!/usr/bin/env bash
# The first job of the release workflow (.github/workflows/release.yml): nothing is built unless
# this passes. Run from a full clone (fetch-depth 0), with GitHub's own GITHUB_* variables.
#
#   scripts/release/check.sh
#
# Always: the workspace version is year.release.revision, the release name is valid, CHANGELOG.md
# has a section for the version with a non-empty "### Upgrade" subsection, and
# scripts/release/debian.env is filled in. On a tag push (a release) also: the tag is exactly "v"
# and the workspace version, and the tagged commit is on origin/main (the branch rules and code
# owner reviews protect main only; a tag can be put on any commit). Writes version, name and
# container to $GITHUB_OUTPUT (standard output without it).
# Tested by scripts/test-release-workflow.sh.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
mode=$(release_mode)
version=$(workspace_version)
valid_version "$version" || die "the workspace version in Cargo.toml is not year.release.revision: '$version'"
name=$(release_name)
container=$(debian_setting DEBIAN_IMAGE)
debian_setting DEBIAN_SNAPSHOT >/dev/null
if [ "$mode" = release ]; then
  [ "${GITHUB_REF_NAME:-}" = "v$version" ] ||
    die "the tag is not v$version (the workspace version in Cargo.toml): '${GITHUB_REF_NAME:-}'"
  git -C "$repo" rev-parse --verify -q refs/remotes/origin/main >/dev/null ||
    die "no origin/main in this clone: check out with fetch-depth 0"
  git -C "$repo" merge-base --is-ancestor HEAD refs/remotes/origin/main ||
    die "the tagged commit is not on main: tag a commit of main"
fi
"$repo/scripts/release/changelog.sh" "$version" >/dev/null
printf 'version=%s\nname=%s\ncontainer=%s\n' "$version" "$name" "$container" >>"${GITHUB_OUTPUT:-/dev/stdout}"
echo "check.sh: $mode of $version ($name) can go ahead" >&2
