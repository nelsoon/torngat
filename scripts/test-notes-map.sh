#!/usr/bin/env bash
# Checks that docs/SECURITY-NOTES.md points at tests that exist (issue #103).
# Usage: scripts/test-notes-map.sh [--lenient] [NOTES_FILE [ROOT]]
#
# Citation format. A sub-point is a bullet (a line starting with "- " at any indent) that has no
# bullet below it indented deeper; an entry's children are its sub-points, and a top-level entry
# with no children is its own.
#   - A sub-point cites its tests after "Test:", "Tests:", "tested by" or "Tested by": every
#     backquoted word up to the end of that sentence is a name.
#         Tests: `a_test_name` (`crates/foo`), `module::other_test`.
#   - A name with "/" is a path (a script, a test file, a directory): it must exist under ROOT, as
#     given or as the end of a longer path ("tests/vectors.rs" for crates/x/tests/vectors.rs).
#   - A name with a space is a label reported by scripts/test-release-workflow.sh, which checks
#     the release workflow entry's labels itself; it is not checked here.
#   - A name with "_" (and no "/") is a Rust test; any other word (`openssl`, `Debug`) is prose
#     and is ignored. Inside parentheses only the first name counts (a path). A test is a `fn`, `mod` or file stem of a .rs file under crates/ or
#     api/. "a::b" passes if b or a does, "a::*" if a does, "prefix_*" if some fn starts so.
#   - A sub-point with no citation says "Not yet enforced (#N)" (an open issue), or
#     "Not yet enforced (issue to file)" until the issue exists.
# Exits 1 and lists each cited name that does not exist and, unless --lenient, each sub-point
# that neither cites a test nor says it is not yet enforced.
set -euo pipefail
lenient=0
if [ "${1:-}" = --lenient ]; then lenient=1; shift; fi
cd "$(dirname "$0")/.."
notes=${1:-docs/SECURITY-NOTES.md}
root=${2:-$PWD}
[ -s "$notes" ] || { echo "FAIL  $notes is missing or empty" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# words: fn and mod names and file stems of the Rust sources; paths: every path under ROOT.
(cd "$root" && {
  grep -rhoE --include='*.rs' '\b(fn|mod) [A-Za-z0-9_]+' crates api 2>/dev/null | sed 's/^[a-z]* //' || true
  find crates api -name '*.rs' 2>/dev/null | sed 's|.*/||; s|\.rs$||' || true
}) | sort -u >"$tmp/words"
(cd "$root" && find . -path ./target -prune -o -path ./.git -prune -o -print | sed 's|^\./||') >"$tmp/paths"

# One line per finding: "cite<TAB>line<TAB>name" or "bare<TAB>line<TAB>start of the sub-point".
awk '
  # The names a citation lists: the backquoted words from the marker to the end of its sentence.
  # Inside parentheses only the word right after "(" counts: the rest is prose.
  function cites(rest,   i, c, q, name, depth, first) {
    q = 0; depth = 0
    for (i = 1; i <= length(rest); i++) {
      c = substr(rest, i, 1)
      if (c == "`") {
        q = !q
        if (q) { name = ""; first = (depth == 0 || substr(rest, i - 1, 1) == "(") }
        else if (first) print "cite\t" ln "\t" name
      } else if (q) name = name c
      else if (c == "(") depth++
      else if (c == ")" && depth > 0) depth--
      else if (c == "." && depth == 0 && substr(rest, i + 1, 1) ~ /^( |)$/) return
    }
  }
  function flush(   rest, found) {
    if (!have) return
    have = 0
    if (deeper) return
    rest = text
    while (match(rest, /(Tests?:|[Tt]ested by) /)) {
      found = 1
      rest = substr(rest, RSTART + RLENGTH)
      cites(rest)
    }
    if (!found && text !~ /[Nn]ot yet enforced \((#[0-9]+|issue to file)\)/)
      print "bare\t" ln "\t" substr(text, 1, 90)
  }
  /^ *- / {
    match($0, /^ */); ind = RLENGTH
    if (have) deeper = (ind > pind)
    flush()
    have = 1; deeper = 0; pind = ind; ln = NR; text = $0; next
  }
  /^ +[^ ]/ && have { text = text " " $0 }
  END { deeper = 0; flush() }
' "$notes" >"$tmp/findings"

has_word() { grep -qxF -- "$1" "$tmp/words"; }
bad=0 checked=0 bare=0
while IFS=$'\t' read -r kind ln name; do
  case $kind in
  bare)
    bare=$((bare + 1)); printf 'UNMARKED  line %s: %s\n' "$ln" "$name" ;;
  cite)
    checked=$((checked + 1))
    ok=0
    case $name in
    *' '*) ok=1 ;;
    */* | *.rs | *.sh) grep -qE -- "(^|/)$(sed 's/[.[\*^$]/\\&/g' <<<"${name%/}")\$" "$tmp/paths" && ok=1 ;;
    *'::*') has_word "${name%%::*}" && ok=1 ;;
    *'::'*) has_word "${name##*::}" && ok=1
      rest=${name%::*}; has_word "${rest##*::}" && ok=1 ;;
    *'*') grep -q -- "^${name%\*}" "$tmp/words" && ok=1 ;;
    *_*) has_word "$name" && ok=1 ;;
    *) ok=1; checked=$((checked - 1)) ;;  # a word without "_": prose (`openssl`, `Debug`), not a test
    esac
    ((ok)) || { bad=$((bad + 1)); printf 'MISSING   line %s: `%s`\n' "$ln" "$name"; } ;;
  esac
done <"$tmp/findings"

echo "notes-map: $checked names checked, $bad missing, $bare sub-points unmarked"
if ((bad > 0)) || { ((lenient == 0)) && ((bare > 0)); }; then exit 1; fi
