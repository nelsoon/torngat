#!/usr/bin/env bash
# Prints the section of CHANGELOG.md for one version, without its heading: the release notes.
#
#   scripts/release/changelog.sh VERSION [FILE]      (FILE: default CHANGELOG.md at the root)
#
# The section starts at the line "## VERSION" (text may follow after a space) and ends at the next
# "## " or "# " heading. It must be there exactly once, and hold exactly one "### Upgrade"
# subsection with at least one non-blank line: how to go from the previous release to this one.
# Headings inside code blocks are not told apart: keep "#" lines out of code blocks in a section.
# Tested by scripts/test-release-workflow.sh.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: changelog.sh VERSION [FILE]"
version=$1 file=${2:-$repo/CHANGELOG.md}
[ -r "$file" ] || die "cannot read $file"
rc=0
section=$(awk -v h="## $version" '
  /^##? / { on = ($0 == h || substr($0, 1, length(h) + 1) == h " "); n += on; next }
  on { print }
  END { exit n == 1 ? 0 : n == 0 ? 3 : 4 }' "$file") || rc=$?
case $rc in
  0) ;;
  3) die "$file has no section '## $version'" ;;
  4) die "$file has more than one section '## $version'" ;;
  *) die "cannot read $file" ;;
esac
rc=0
awk '/^#+ / { on = ($0 ~ /^### Upgrade[[:space:]]*$/); n += on; next }
  on && /[^[:space:]]/ { text = 1 }
  END { exit n != 1 ? 3 : text ? 0 : 4 }' <<<"$section" || rc=$?
case $rc in
  0) ;;
  3) die "the section '## $version' of $file must have one '### Upgrade' subsection" ;;
  *) die "the '### Upgrade' subsection of '## $version' in $file is empty" ;;
esac
# Without the blank lines around it.
sed -e '/[^[:space:]]/,$!d' <<<"$section" | tac | sed -e '/[^[:space:]]/,$!d' | tac
