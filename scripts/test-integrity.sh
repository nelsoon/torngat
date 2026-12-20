#!/usr/bin/env bash
# Fails if the diff against a base ref weakens tests: fewer tests or asserts, a test name that is in
# the base's .rs files the diff touches and no longer in them (a removed or renamed test, even when
# another is added), new #[ignore] outside
# crates/agent/tests (also as cfg_attr(…, ignore), on one line or several), new
# #[should_panic]/todo!/unimplemented!, new cfg(any())/cfg(not(all()))/cfg(false) (code and tests
# that never compile), deleted test files, changed or deleted known-answer vectors (fixtures,
# testdata, vectors*/ directories, vectors.rs, long hex strings), or fewer default
# store-simulation seeds.
# Usage: scripts/test-integrity.sh [base-ref]  (default origin/main)
# CI runs the base branch's copy of this script (.github/workflows/test-integrity.yml), so a PR
# cannot weaken the checker that checks it; a change here takes effect for the PRs after it.
set -euo pipefail
export LC_ALL=C # sort and comm must agree on the order
cd "$(dirname "$0")/.."
base=$(git merge-base "${1:-origin/main}" HEAD)
diff=$(git diff -U0 "$base" HEAD -- '*.rs')
count() { grep -E "^$1" <<<"$diff" | grep -v -E "^(\+\+\+|---)" | grep -cE "$2" || true; }
fail=()
for p in '#\[(tokio::)?test' 'assert(_eq|_ne|_matches)?!' 'prop_assert'; do
  r=$(count - "$p"); a=$(count '\+' "$p")
  (( r > a )) && fail+=("net $((r - a)) fewer matches of '$p'")
done
# By name: the count above passes a test removed and another added. The names of the `#[test]` and
# `#[…::test]` fns of every .rs file the diff adds, changes or deletes, at the base and at HEAD, as
# multisets (a test moved to another touched or a new file, or in a renamed file, is the same name;
# a name in two modules counts twice). Each line is first cut down to its code: comments (`//`,
# and `/* … */` nested and over several lines) are cut out, so a test wrapped in one is gone at
# HEAD; the text of string literals (over several lines too, raw strings `r#"…"#` with their hash
# count, byte and C strings) and of char literals (`'"'`, `'\"'`, `'\u{…}'`, non-ASCII) is cut
# to `""` and `''`, so nothing in a literal opens a comment or reads as an attribute. An
# attribute runs until its brackets balance; a test attribute may follow another on its line,
# and the fn may follow it there. A file that ends inside a comment or a string, or a char
# literal that cannot be read, fails the function, as does a failure of git or awk (and so the
# check): a list that could not be made is never read as an empty one, or a short one.
test_names() { # REF FILE...: one name per line
  local ref=$1 f; shift
  for f in "$@"; do
    git cat-file -e "$ref:$f" 2>/dev/null || continue
    git show "$ref:$f" | awk '
      # Comment depth `blk`, string state `str` (1 a string, 2 a raw string closed by `"` and
      # `hashes` hashes) carry over from line to line.
      function strip(s,    out, i, n, c, j) {
        out = ""; n = length(s)
        for (i = 1; i <= n; i++) {
          c = substr(s, i, 1)
          if (blk) {
            if (substr(s, i, 2) == "*/") { blk--; i++ } else if (substr(s, i, 2) == "/*") { blk++; i++ }
          } else if (str == 1) {
            if (c == "\\") i++; else if (c == "\"") str = 0
          } else if (str == 2) {
            if (c == "\"" && substr(s, i + 1, hashes) == hashpat) { str = 0; i += hashes }
          } else if (c == "\"") { str = 1; out = out "\"\""
          } else if (c == "r" && match(substr(s, i), /^r#*"/) && raw_start(s, i)) {
            str = 2; hashes = RLENGTH - 2; hashpat = substr(s, i + 1, hashes)
            out = out "\"\""; i += RLENGTH - 1
          } else if (c == "\047") {
            if (substr(s, i + 1, 1) == "\\") {
              # An escaped char (`\n`, `\x41`, `\u{…}`, an escaped quote): it ends at the next
              # quote after the escaped char.
              if (!(j = index(substr(s, i + 3), "\047"))) exit 1
              i += j + 2; out = out "\047\047"
            } else if (substr(s, i + 2, 1) == "\047") { i += 2; out = out "\047\047"
            } else if (match(substr(s, i), /^\047[^\001-\177]+\047/)) { i += RLENGTH - 1; out = out "\047\047"
            } else out = out c # a lifetime or a label
          } else if (substr(s, i, 2) == "//") { return out
          } else if (substr(s, i, 2) == "/*") { blk++; i++
          } else out = out c
        }
        return out
      }
      # An `r` at i starts a raw string when it is not the end of a name, or is one after a `b`
      # or `c` that is not (`br"…"`, `cr"…"`). A byte of 128 or more is part of a name (`ér`).
      function raw_start(s, i,    p) {
        p = i > 1 ? substr(s, i - 1, 1) : ""
        if (p ~ /[bc]/) p = i > 2 ? substr(s, i - 2, 1) : ""
        return p !~ /[A-Za-z0-9_]|[^\001-\177]/
      }
      function nesting(s) { return gsub(/[[(]/, "", s) - gsub(/[])]/, "", s) }
      BEGIN { fnre = "(^|[^A-Za-z0-9_])fn [A-Za-z0-9_]+" }
      { $0 = strip($0); sub(/^[[:space:]]+/, "") }
      depth > 0 { depth += nesting($0); next }
      $0 == "" { next }
      /^#\[/ {
        if ($0 ~ /(^|[]][[:space:]]*)#\[([A-Za-z_]+::)*test([](]|$)/) pending = 1
        depth = nesting($0)
        if (depth > 0 || $0 !~ fnre) next
      }
      pending && match($0, fnre) {
        n = substr($0, RSTART, RLENGTH); sub(/.*fn /, "", n); print n
      }
      { pending = 0 }
      END { if (blk || str) exit 1 }' || return 1
  done
}
mapfile -d '' -t touched < <(git diff -z --no-renames --name-only --diff-filter=AMD "$base" HEAD -- '*.rs')
if (( ${#touched[@]} )); then
  if names_base=$(test_names "$base" "${touched[@]}") && names_head=$(test_names HEAD "${touched[@]}"); then
    gone_tests=$(comm -23 <(sort <<<"$names_base") <(sort <<<"$names_head") | tr '\n' ' ')
    [[ -n "${gone_tests// /}" ]] && fail+=("removes or renames tests: $gone_tests")
  else
    fail+=("could not list the test names (git or awk failed)")
  fi
fi
for p in '#\[should_panic' 'todo!\(' 'unimplemented!\('; do
  r=$(count - "$p"); a=$(count '\+' "$p")
  (( a > r )) && fail+=("adds '$p'")
done
# An ignore is `#[ignore…]`, `#[cfg_attr(…, ignore…)]`, or a line that is only `ignore…` (the last
# argument of a cfg_attr that rustfmt split over several lines).
ig='#\[ignore|cfg_attr\(.*[,[:space:]]ignore[[:space:]]*([=,)]|\])|^\+[[:space:]]*ignore[[:space:]]*([=,)]|\]|$)'
ign=$(git diff -U0 "$base" HEAD -- '*.rs' ':(exclude)crates/agent/tests/**' | grep -E '^\+[^+]' | grep -cE "$ig" || true)
(( ign > 0 )) && fail+=("adds $ign #[ignore] outside crates/agent/tests")
lab=$(git diff -U0 "$base" HEAD -- 'crates/agent/tests/*.rs' | grep -E '^\+[^+]' | grep -E "$ig" | grep -vcE '(#\[ignore|ignore)[[:space:]]*=[[:space:]]*"needs' || true)
(( lab > 0 )) && fail+=("adds #[ignore] without a \"needs …\" reason")
# Code that never compiles hides a test, or whatever it guards.
off=$(grep -E '^\+[^+]' <<<"$diff" | grep -cE 'cfg\([[:space:]]*(any\([[:space:]]*\)|false|not\([[:space:]]*all\([[:space:]]*\)[[:space:]]*\))[[:space:]]*\)' || true)
(( off > 0 )) && fail+=("adds $off cfg(any()), cfg(not(all())) or cfg(false)")
# Also a `feature = "name"` no Cargo.toml declares (`feature = "never"`): it is never on. Declared
# are the keys under [features] and the optional dependencies (an implicit feature each; one
# written `{ …, optional = true }` on its line, or as a `[…dependencies.name]` table). Lines that
# are only a comment are not looked at. One list for the whole tree, not one per crate: the lines
# are read as text, and a test that holds another crate's code in a string
# (crates/torngatd/tests/store_sides.rs) names that crate's features.
if declared=$(git ls-files -z '*Cargo.toml' | xargs -r0 awk '
    /^\[/ {
      f = ($0 == "[features]"); d = ($0 ~ /dependencies\]$/); t = ""
      if (match($0, /dependencies\.[A-Za-z0-9_-]+\]$/)) t = substr($0, RSTART + 13, RLENGTH - 14)
    }
    (f || d && /optional[[:space:]]*=[[:space:]]*true/) && /^[A-Za-z0-9_-]+[[:space:]]*=/ {
      sub(/[[:space:]]*=.*/, ""); print
    }
    t != "" && /^optional[[:space:]]*=[[:space:]]*true/ { print t }'); then
  unknown=$(grep -E '^\+[^+]' <<<"$diff" | grep -vE '^\+[[:space:]]*//' \
    | grep -oE 'feature[[:space:]]*=[[:space:]]*"[^"]*"' | sed -E 's/.*"([^"]*)"/\1/' | sort -u \
    | grep -vxFf <(printf '%s\n' "$declared") | tr '\n' ' ' || true)
  [[ -n "${unknown// /}" ]] && fail+=("adds cfg(feature = …) for features no Cargo.toml declares: $unknown")
else
  fail+=("could not list the declared features (git or awk failed)")
fi
# Known-answer vectors are only ever added to: no changed or deleted fixture file, and no removed
# line that holds a long hex string, a known-answer or vector test name, or any line of a
# vectors.rs, unless the same line is added back (a move; leading and trailing blanks do not count,
# so a re-indented line is the same line). A modified, deleted, renamed or type-changed fixture file
# needs the label.
fx=$(git -c core.quotepath=off diff -z --name-only --diff-filter=MDRT "$base" HEAD -- \
  '*/fixtures/*' '*/vectors*/*' '*/testdata/*' | tr '\0' ' ' || true)
[[ -n "$fx" ]] && fail+=("changes or deletes known-answer fixtures: $fx")
kat='"[0-9a-fA-F]{32,}"|fn [a-z0-9_]*(known_answer|vector)'
trim() { sed -E 's/^([-+])[[:space:]]+/\1/; s/[[:space:]]+$//'; }
gone=$({ grep -E '^-[^-]' <<<"$diff" | grep -E "$kat" || true
  git diff -U0 "$base" HEAD -- '*/vectors.rs' '*known_answer*.rs' | grep -E '^-[^-]' || true; } | trim | sort -u)
back=$(grep -E '^\+[^+]' <<<"$diff" | trim | sed 's/^+/-/' | sort -u || true)
lost=$(comm -23 <(printf '%s\n' "$gone") <(printf '%s\n' "$back") | grep -c . || true)
(( lost > 0 )) && fail+=("removes or changes $lost known-answer vector line(s)")
del=$(git diff --name-only --diff-filter=D "$base" HEAD -- '*/tests/*' 'tests/*' || true)
[[ -n "$del" ]] && fail+=("deletes test files: $(tr '\n' ' ' <<<"$del")")
if git cat-file -e "$base:crates/store/tests/sim.rs" 2>/dev/null && ! grep -q '(None, None) => (0\.\.8)' crates/store/tests/sim.rs; then
  fail+=("changes the default store-simulation seeds")
fi
if (( ${#fail[@]} )); then
  printf 'test-integrity: possible test weakening against %s:\n' "${1:-origin/main}" >&2
  printf '  - %s\n' "${fail[@]}" >&2
  echo "If intended, the owner adds the 'tests-change-approved' label to the PR." >&2
  exit 1
fi
echo "test-integrity: ok"
