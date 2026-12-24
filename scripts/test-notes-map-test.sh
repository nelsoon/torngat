#!/usr/bin/env bash
# Test for scripts/test-notes-map.sh: a fixture tree with tests, a helper fn, a commented-out
# test and a module, cited well and badly. Usage: scripts/test-notes-map-test.sh
set -euo pipefail
cd "$(dirname "$0")/.."
script=$PWD/scripts/test-notes-map.sh
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir -p "$t/crates/x/src" "$t/scripts"
cat >"$t/crates/x/src/lib.rs" <<'EOF'
fn a_helper() {}
mod a_bare_mod {
    fn inside() {}
}
// #[test]
// fn a_commented_test() {}
#[cfg(test)]
mod tests {
    #[test]
    fn a_good_test() {}

    /// A doc line and another attribute between.
    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::unwrap_used)]
    async fn an_async_test() {}

    #[ignore = "needs a lab"]
    #[test]
    fn lab() {}
}
EOF
: >"$t/scripts/test-good.sh"
mkdir -p "$t/formulas/internal/x" "$t/formulas/vendor/y"
printf 'package x\n\nfunc TestGood(t *testing.T) {\n}\n\n// func TestCommented(t *testing.T) {\n\nfunc FuzzGood(f *testing.F) {\n}\n' \
  >"$t/formulas/internal/x/x_test.go"
printf 'package y\n\nfunc TestVendored(t *testing.T) {\n}\n' >"$t/formulas/vendor/y/y_test.go"
for d in _off .off testdata; do
  mkdir -p "$t/formulas/internal/$d"
  printf 'package z\n\nfunc TestLeftOut(t *testing.T) {\n}\n' >"$t/formulas/internal/$d/z_test.go"
done
printf 'package x\n\nfunc TestLeftOut(t *testing.T) {\n}\n' >"$t/formulas/internal/x/_y_test.go"
echo 'module m' >"$t/formulas/go.mod"

pass=0 fail=0
# check EXPECT_RC LABEL OUTPUT_PATTERN NOTES_TEXT [FLAG]
check() {
  local want=$1 label=$2 pat=$3 out rc=0
  printf '%s\n' "$4" >"$t/notes.md"
  out=$("$script" ${5:+"$5"} "$t/notes.md" "$t" 2>&1) || rc=$?
  if [ "$rc" = "$want" ] && grep -qE -- "$pat" <<<"$out"; then
    pass=$((pass + 1)); printf 'ok    %s\n' "$label"
  else
    fail=$((fail + 1)); printf 'FAIL  %s (rc %s)\n%s\n' "$label" "$rc" "$out"
  fi
}

check 0 'a cited test that exists passes' '3 names checked, 0 missing, 0 sub-points unmarked' \
  '- **e**
  - Rule one. Tests: `a_good_test` (`crates/x`), `scripts/test-good.sh`.'
check 1 'a cited test that does not exist fails and is named' 'MISSING +line 2: `a_gone_test`' \
  '- **e**
  - Rule one. Tests: `a_good_test`, `a_gone_test`.'
check 1 'a cited path that does not exist fails' 'MISSING +line 2: `scripts/gone.sh`' \
  '- **e**
  - Rule. Tested by `scripts/gone.sh`.'
check 0 'cited Go tests that exist pass' '2 names checked, 0 missing' \
  '- **e**
  - Rule. Tests: `TestGood`, `FuzzGood`.'
check 1 'a cited Go test that does not exist fails' 'MISSING +line 2: `TestGone`' \
  '- **e**
  - Rule. Tests: `TestGood`, `TestGone`.'
check 1 'a commented-out Go test is none' 'MISSING +line 2: `TestCommented`' \
  '- **e**
  - Rule. Test: `TestCommented`.'
check 1 'a Go test of a vendored module is none' 'MISSING +line 2: `TestVendored`' \
  '- **e**
  - Rule. Test: `TestVendored`.'
check 1 'a Go test where Go does not look is none' 'MISSING +line 2: `TestLeftOut`' \
  '- **e**
  - Rule. Test: `TestLeftOut`.'
echo 'module n' >"$t/formulas/internal/x/go.mod"
check 1 'a module inside formulas/ fails' 'a module inside formulas/.*internal/x/go\.mod' \
  '- **e**
  - Rule. Test: `TestGood`.'
rm "$t/formulas/internal/x/go.mod"
check 1 'an unmarked sub-point fails' 'UNMARKED +line 3: +- Rule two' \
  '- **e**
  - Rule one. Test: `a_good_test`.
  - Rule two has nothing.'
check 0 'an unmarked sub-point is only listed with --lenient' 'UNMARKED +line 2' \
  '- **e**
  - Rule two has nothing.' --lenient
check 0 'a "Not yet enforced" marker is accepted, with an issue or to be filed' '0 missing, 0 sub-points unmarked' \
  '- **e**
  - Rule one. Not yet enforced (#103).
  - Rule two. Not yet enforced (issue to file).'
check 0 'a parent is not a sub-point; its children are' '1 names checked, 0 missing, 0 sub-points unmarked' \
  '- **e**
  - Parent without a citation:
    - Child. Tests: `a_good_test`.'
check 0 'prose after the sentence, and words in parentheses, are not names' '2 names checked, 0 missing' \
  '- **e**
  - Rule. Tests: `a_good_test` (`crates/x`, the `not_a_test_name` case). Then `another_prose_name` is said.'
check 1 'a citation that continues on the next line is read' 'MISSING +line 2: `a_gone_test`' \
  '- **e**
  - Rule. Tests: `a_good_test`,
    `a_gone_test`.'
check 0 'a test behind a doc line and other attributes, its module and its file pass' \
  '5 names checked, 0 missing' \
  '- **e**
  - Rule. Tests: `an_async_test`, `tests::a_good_test`, `lib::tests::an_async_test`,
    `lib::tests`, `x::*`.'
check 1 'a fn that is not a test fails' 'MISSING +line 2: `a_helper`' \
  '- **e**
  - Rule. Test: `a_helper`.'
check 1 'a commented-out test fails' 'MISSING +line 2: `a_commented_test`' \
  '- **e**
  - Rule. Test: `a_commented_test`.'
check 1 'a module is not a test' '2 names checked, 2 missing' \
  '- **e**
  - Rule. Tests: `a_bare_mod`, `a_bare_mod::tests`.'
check 1 'a test under the wrong module fails' 'MISSING +line 2: `wrong::a_good_test`' \
  '- **e**
  - Rule. Tests: `wrong::a_good_test`.'
check 1 'a word without "_" is checked when it names a test, prose otherwise' \
  '2 names checked, 1 missing' \
  '- **e**
  - Rule. Tests: `lab`, `openssl`, `a_gone_test` (`Store::helper`, a type'"'"'s method).'

echo "notes-map-test: $pass passed, $fail failed"
((fail == 0))
