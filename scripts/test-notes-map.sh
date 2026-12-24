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
#   - A name with "/" or ending ".rs" or ".sh" is a path (a script, a test file, a directory): it
#     must exist under ROOT, as given or as the end of a longer path ("tests/vectors.rs" for
#     crates/x/tests/vectors.rs).
#   - A name with a space is a label reported by scripts/test-release-workflow.sh, which checks
#     the release workflow entry's labels itself; it is not checked here.
#   - `TestName` and `FuzzName` are Go tests: a `func` of that name in a *_test.go under formulas/
#     that Go runs: not in vendor/, testdata/ or a path with a part that starts with "_" or ".". A
#     go.mod below formulas/go.mod fails: Go leaves out the tests under it.
#   - Any other name is a Rust test: a `fn` under crates/ or api/ whose attributes (doc lines and
#     comments may sit between) include `#[test]`, `#[tokio::test]`, another `#[path::test]`, or
#     `#[ignore ...]`; a commented-out `fn` is not one. "a::b" passes if b is such a test and every
#     part before it, in any order, is its file's stem, a directory above it or a `mod` around it;
#     "a::tests" if some test sits in a module `tests` under a; "a::*" if some test sits under a;
#     "prefix_*" if some test's name starts so. A word with no "_" and no "::" that names no test
#     is prose (`openssl`, `Debug`) and is ignored, so a typo in such a test name goes unseen.
#   - Inside parentheses only the first name counts (usually a path); a "Type::item" there (a
#     name starting with a capital) is the code the test exercises, not a test, and is ignored.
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
# tests: "name<TAB>scopes" per test fn, the scopes being the parts of its path below the root
# (".rs" dropped) and the inline modules around it. paths: every path under ROOT.
(cd "$root" && find crates api -name '*.rs' -exec awk '
  FNR == 1 { pending = 0; n = 0; path = FILENAME; sub(/\.rs$/, "", path); gsub(/\//, " ", path) }
  { line = $0; match(line, /^ */); ind = RLENGTH; line = substr(line, ind + 1) }
  # An inline module ends at the "}" at its own indent (the tree is rustfmt-formatted).
  n && ind == at[n] && line ~ /^}/ { n--; next }
  line ~ /^\/\// { next }
  line ~ /^#\[(([A-Za-z_]+::)*test[](]|ignore)/ { pending = 1; next }
  line ~ /^#\[/ || line == "" { next }
  {
    if (pending && match(line, /(^|[^A-Za-z0-9_])fn [A-Za-z0-9_]+/)) {
      name = substr(line, RSTART, RLENGTH); sub(/.*fn /, "", name)
      s = path; for (i = 1; i <= n; i++) s = s " " mods[i]
      print name "\t" s
    }
    pending = 0
    if (match(line, /^(pub(\([a-z]+\))? )?mod [A-Za-z0-9_]+ \{$/)) {
      m = substr(line, RSTART, RLENGTH); sub(/.*mod /, "", m); sub(/ \{$/, "", m)
      n++; mods[n] = m; at[n] = ind
    }
  }
' {} + 2>/dev/null || true) >"$tmp/tests"
nested=$(cd "$root" && find formulas -mindepth 2 -name go.mod 2>/dev/null || true)
[ -z "$nested" ] || { echo "FAIL  a module inside formulas/, whose tests Go leaves out: $nested" >&2; exit 1; }
(cd "$root" && find formulas \( -name vendor -o -name testdata -o -name '_*' -o -name '.*' \) -prune -o -name '*_test.go' -exec \
  sed -nE 's|^func ((Test\|Fuzz)[A-Z][A-Za-z0-9_]*)\(.*|\1\tformulas|p' {} + 2>/dev/null || true) >>"$tmp/tests"
(cd "$root" && find . -path ./target -prune -o -path ./.git -prune -o -print | sed 's|^\./||') >"$tmp/paths"

# One line per finding: "cite<TAB>line<TAB>name" or "bare<TAB>line<TAB>start of the sub-point".
awk '
  # The names a citation lists: the backquoted words from the marker to the end of its sentence.
  # Inside parentheses only the word right after "(" counts, unless it is a "Type::item": the
  # code under test, not a test. The rest is prose.
  function cites(rest,   i, c, q, name, depth, first) {
    q = 0; depth = 0
    for (i = 1; i <= length(rest); i++) {
      c = substr(rest, i, 1)
      if (c == "`") {
        q = !q
        if (q) { name = ""; first = (depth == 0 || substr(rest, i - 1, 1) == "(") }
        else if (first && !(depth && name ~ /^[A-Z][A-Za-z0-9_]*::/)) print "cite\t" ln "\t" name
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

# has_test NAME [SCOPE...]: some test is named NAME ("" any, "x*" starting with x) and sits under
# every SCOPE.
has_test() {
  awk -F'\t' -v name="$1" -v want="${*:2}" '
    BEGIN { nw = split(want, w, " "); if (name ~ /\*$/) prefix = substr(name, 1, length(name) - 1) }
    name == "" || $1 == name || (prefix != "" && index($1, prefix) == 1) {
      n = split($2, s, " "); delete have; for (i = 1; i <= n; i++) have[s[i]] = 1
      for (i = 1; i <= nw; i++) if (!(w[i] in have)) next
      found = 1; exit
    }
    END { exit !found }' "$tmp/tests"
}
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
    *::*) scopes=${name%::*}; scopes=${scopes//::/ }
      case ${name##*::} in
      '*') has_test "" $scopes && ok=1 ;;
      tests) has_test "" $scopes tests && ok=1 ;;
      *) has_test "${name##*::}" $scopes && ok=1 ;;
      esac ;;
    *\* | *_* | Test[A-Z]* | Fuzz[A-Z]*) has_test "$name" && ok=1 ;;
    *) has_test "$name" && ok=1 || { ok=1; checked=$((checked - 1)); } ;; # prose (`openssl`)
    esac
    ((ok)) || { bad=$((bad + 1)); printf 'MISSING   line %s: `%s`\n' "$ln" "$name"; } ;;
  esac
done <"$tmp/findings"

echo "notes-map: $checked names checked, $bad missing, $bare sub-points unmarked"
if ((bad > 0)) || { ((lenient == 0)) && ((bare > 0)); }; then exit 1; fi
