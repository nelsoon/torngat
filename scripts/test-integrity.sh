#!/usr/bin/env bash
# Fails if the diff against a base ref weakens tests: fewer tests or asserts, new #[ignore] outside
# crates/agent/tests, new #[should_panic]/todo!/unimplemented!, deleted test files, or fewer
# default store-simulation seeds. Usage: scripts/test-integrity.sh [base-ref]  (default origin/main)
set -euo pipefail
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
ign=$(git diff -U0 "$base" HEAD -- '*.rs' ':(exclude)crates/agent/tests/**' | grep -E '^\+[^+]' | grep -c '#\[ignore' || true)
(( ign > 0 )) && fail+=("adds $ign #[ignore] outside crates/agent/tests")
lab=$(git diff -U0 "$base" HEAD -- 'crates/agent/tests/*.rs' | grep -E '^\+[^+]' | grep '#\[ignore' | grep -vc '#\[ignore = "needs' || true)
(( lab > 0 )) && fail+=("adds #[ignore] without a \"needs …\" reason")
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
