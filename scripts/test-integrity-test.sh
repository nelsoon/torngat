#!/usr/bin/env bash
# Test for the by-name check of scripts/test-integrity.sh: a scratch repository whose branches
# remove, rename, add and move tests. Usage: scripts/test-integrity-test.sh [SCRIPT]
# (SCRIPT defaults to scripts/test-integrity.sh; pass the previous copy to see the cases it misses.)
set -euo pipefail
cd "$(dirname "$0")/.."
script=$(realpath "${1:-scripts/test-integrity.sh}")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
cd "$t"
git init -q -b main .
git config user.email t@example.invalid
git config user.name t
git config commit.gpgsign false
mkdir -p scripts crates/x/src
cp "$script" scripts/test-integrity.sh
cat >crates/x/src/lib.rs <<'RS'
#[cfg(test)]
mod tests {
    #[test]
    fn keeps_one() { assert!(true); }

    #[tokio::test]
    async fn keeps_two() { assert!(true); }
}
RS
echo 'fn other() {}' >crates/x/src/other.rs
git add -A && git commit -qm base

pass=0 fail=0
# check WANT_RC LABEL OUTPUT_PATTERN: runs the checker on the commit made from the working tree.
check() {
  local want=$1 label=$2 pat=$3 out rc=0
  git checkout -q -b work && git add -A && git commit -qm "$label"
  out=$(bash scripts/test-integrity.sh main 2>&1) || rc=$?
  if [ "$rc" = "$want" ] && grep -qE -- "$pat" <<<"$out"; then
    echo "ok    $label"; pass=$((pass + 1))
  else
    echo "FAIL  $label (rc $rc, wanted $want): $out"; fail=$((fail + 1))
  fi
  git checkout -q main && git branch -qD work
}
sub() { sed -i "$1" crates/x/src/lib.rs; }

sub 's/fn keeps_one/fn renamed_one/'
check 1 "a renamed test" 'removes or renames tests: keeps_one'
sub 's/fn keeps_one() { assert!(true); }/fn keeps_x() { assert!(true); }/'
sub 's/^}$/    #[test]\n    fn added_one() { assert!(true); }\n}/'
check 1 "a test removed and another added (the same count)" 'removes or renames tests: keeps_one'
sub '/#\[tokio::test\]/,/keeps_two/d'
check 1 "a removed test" 'removes or renames tests: keeps_two'
sub 's/^}$/    #[test]\n    fn a_third() {}\n}/'
check 0 "an added test" 'test-integrity: ok'
sub '/#\[test\]/,/keeps_one/d'
printf '#[test]\nfn keeps_one() { assert!(true); }\n' >>crates/x/src/other.rs
check 0 "a test moved to another touched file" 'test-integrity: ok'
rm crates/x/src/lib.rs
check 1 "a file with tests deleted" 'removes or renames tests: keeps_one keeps_two'
echo '// a comment' >>crates/x/src/other.rs
check 0 "a change with no test touched" 'test-integrity: ok'

echo "test-integrity-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
