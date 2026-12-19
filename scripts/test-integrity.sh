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
# a name in two modules counts twice). An attribute runs until its brackets balance (escaped
# characters, string literals and a `//` comment left out); a test attribute may follow another
# on its line, and the fn may follow it there. `/* … */` comments (nested too, over several lines)
# are cut out first, so a test wrapped in one is gone at HEAD. A failure of git or awk fails the
# function (and so the check): a list that could not be made is never read as an empty one.
test_names() { # REF FILE...: one name per line
  local ref=$1 f; shift
  for f in "$@"; do
    git cat-file -e "$ref:$f" 2>/dev/null || continue
    git show "$ref:$f" | awk '
      function strip(s,    out, i, n, c, two, q) {
        out = ""; n = length(s); q = 0
        for (i = 1; i <= n; i++) {
          c = substr(s, i, 1); two = substr(s, i, 2)
          if (blk) {
            if (two == "*/") { blk--; i++ } else if (two == "/*") { blk++; i++ }
          } else if (q) {
            if (c == "\\") { out = out two; i++; continue }
            if (c == "\"") q = 0
            out = out c
          } else if (substr(s, i, 3) == "\047\"\047") { out = out substr(s, i, 3); i += 2
          } else if (c == "\"") { q = 1; out = out c
          } else if (two == "//") { return out substr(s, i)
          } else if (two == "/*") { blk++; i++
          } else out = out c
        }
        return out
      }
      function nesting(s) {
        gsub(/\\./, "", s); gsub(/"[^"]*"/, "", s); sub(/\/\/.*/, "", s)
        return gsub(/[[(]/, "", s) - gsub(/[])]/, "", s)
      }
      BEGIN { fnre = "(^|[^A-Za-z0-9_])fn [A-Za-z0-9_]+" }
      { $0 = strip($0); sub(/^[[:space:]]+/, "") }
      depth > 0 { depth += nesting($0); next }
      /^\/\// || $0 == "" { next }
      /^#\[/ {
        if ($0 ~ /(^|[]][[:space:]]*)#\[([A-Za-z_]+::)*test([](]|$)/) pending = 1
        depth = nesting($0)
        if (depth > 0 || $0 !~ fnre) next
      }
      pending && match($0, fnre) {
        n = substr($0, RSTART, RLENGTH); sub(/.*fn /, "", n); print n
      }
      { pending = 0 }' || return 1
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
# Also a `feature = "name"` no Cargo.toml declares under [features] (`feature = "never"`): it is
# never on. Lines that are only a comment are not looked at.
if declared=$(git ls-files -z '*Cargo.toml' | xargs -r0 awk '/^\[/ { f = ($0 == "[features]") }
    f && /^[A-Za-z0-9_-]+[[:space:]]*=/ { sub(/[[:space:]]*=.*/, ""); print }'); then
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
