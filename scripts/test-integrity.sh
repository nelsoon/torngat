#!/usr/bin/env bash
# Fails if the diff against a base ref weakens tests: fewer tests or asserts, new #[ignore] outside
# crates/agent/tests (also as cfg_attr(…, ignore), on one line or several), new
# #[should_panic]/todo!/unimplemented!, new cfg(any())/cfg(not(all()))/cfg(false) (code and tests
# that never compile), deleted test files, changed or deleted known-answer vectors (fixtures,
# testdata, vectors*/ directories, vectors.rs, long hex strings; a fixture may only grow by text
# lines added at its end), or fewer default store-simulation seeds.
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
# Known-answer vectors are only ever added to: no changed or deleted fixture file, and no removed
# line that holds a long hex string, a known-answer or vector test name, or any line of a
# vectors.rs, unless the same line is added back (a move).
# A fixture file may only grow at its end: a text file whose every change is lines added after its
# old last line. Anything else (binary, a removed or changed line, a line inserted earlier, a
# rename or a deletion) needs the label.
appended() { # file $1 changed only by lines added at its end
  local stat old hunks
  stat=$(git diff --numstat "$base" HEAD -- "$1")
  [[ $stat =~ ^[0-9]+$'\t'0$'\t' ]] || return 1
  old=$(git show "$base:$1" | wc -l)
  hunks=$(git diff -U0 "$base" HEAD -- "$1" | grep '^@@' || true)
  [[ -n $hunks ]] && ! grep -qvE "^@@ -$old,0 \+" <<<"$hunks"
}
fx=()
while IFS= read -r -d '' st && IFS= read -r -d '' f; do
  [[ $st == M ]] && appended "$f" && continue
  fx+=("$f")
done < <(git diff -z --no-renames --name-status --diff-filter=MD "$base" HEAD -- \
  '*/fixtures/*' '*/vectors*/*' '*/testdata/*' || true)
((${#fx[@]})) && fail+=("changes or deletes known-answer fixtures: ${fx[*]}")
kat='"[0-9a-fA-F]{32,}"|fn [a-z0-9_]*(known_answer|vector)'
gone=$({ grep -E '^-[^-]' <<<"$diff" | grep -E "$kat" || true
  git diff -U0 "$base" HEAD -- '*/vectors.rs' '*known_answer*.rs' | grep -E '^-[^-]' || true; } | sort -u)
back=$(grep -E '^\+[^+]' <<<"$diff" | sed 's/^+/-/' | sort -u || true)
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
