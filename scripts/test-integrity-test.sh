#!/usr/bin/env bash
# Test for the by-name check of scripts/test-integrity.sh: a scratch repository whose branches
# remove, rename, add and move tests (also to a new file, and with the file renamed), with the
# attribute on several lines, on the fn's own line, after another or before a comment, and in a
# file with a non-ASCII name; a test wrapped in a block comment, also one opened after a raw string
# ending in a backslash or after the char literal '\"'; a test after a raw string over several
# lines holding /*, after char literals and lifetimes, and after a name that ends in a non-ASCII
# byte and `r` before `#"`; a file that ends inside a comment; a feature its crate does not declare
# (also one only another crate declares), and features of optional dependencies; tests under a cfg
# that is off (`windows`, `not(feature = "x")`, `target_os`, on an item, a module, a file or an
# inner attribute) and the cfgs that are on, also `name = "…"` cfgs of other targets (`target_arch`,
# `panic`, …); a `mod x;` that is off or removed, which hides its files (a mod.rs, a module of an
# inline module, a #[path], a test crate's module), and one moved; a Cargo.toml alone that removes
# a feature or adds `test`, `harness` or `autotests = false`; an optional dependency that a `dep:`
# hides; `unexpected_cfgs`; text that only looks like a feature (comments, literals,
# `target_feature`); and an awk or a git that fails. The same for the tests of web/ (*.test.*,
# *.spec.*): a test or a case removed, renamed, moved or commented out, fewer expect(), the forms
# of skip, only, todo, fixme and fails, text that only looks like one, a deleted file, a file that
# cannot be read, and what runs them: the runners' settings, the scripts of web/package.json and
# scripts/web-check.sh.
# Usage: scripts/test-integrity-test.sh [SCRIPT] (SCRIPT defaults to scripts/test-integrity.sh;
# pass the previous copy to see the cases it misses.)
set -euo pipefail
cd "$(dirname "$0")/.."
script=$(realpath "${1:-scripts/test-integrity.sh}")
t=$(mktemp -d)
bin=$(mktemp -d) # a fake awk for the case of an awk that fails, outside the scratch repository
trap 'rm -rf "$t" "$bin"' EXIT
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

    #[tokio::test(
        flavor = "multi_thread",
    )]
    async fn keeps_multi_line() { assert!(true); }

    #[test] fn keeps_one_line() { assert!(true); }

    #[test]
    fn string_holder() {
        let _ = "x\n\
                 #[cfg(all(test, feature = \"y\"))]\n";
    }

    #[test]
    fn after_string() {}

    #[test] // see (note
    fn commented() {}

    #[test]
    fn after_comment() {}

    #[test]
    fn has_glob() { let _ = "**/*.rs /* x"; }

    #[test]
    fn after_glob() {}

    #[cfg(test)] #[test] fn two_attrs() {}

    fn chars<'a>(_: &'a str) -> [char; 5] { ['"', '\'', '\u{22}', 'é', '\x22'] }

    #[test]
    fn after_chars() {}

    const _: &str = r"\"; // r
    #[test]
    fn hidden_by_raw() {}
    // end r

    const _: char = '\"'; // c
    #[test]
    fn hidden_by_char() {}
    // end c

    const _: () = ér#"x";

    #[test]
    fn after_ident() {}

    const RAW: &str = r#"
        a "quoted" path /home/*/.ssh
    "#;

    #[test]
    fn after_raw() {}
    const CLOSE: &str = "*/";
}
RS
printf '[package]\nname = "x"\n\n[features]\n# a comment\nreal = []\n\n[dependencies]\nnever = "1"\nopt = { version = "1", optional = true }\n\n[dependencies.tbl]\nversion = "1"\noptional = true\n' >crates/x/Cargo.toml
mkdir -p crates/y/src
printf '[package]\nname = "y"\n\n[features]\nonly_y = []\n' >crates/y/Cargo.toml
echo 'fn y() {}' >crates/y/src/lib.rs
echo 'fn other() {}' >crates/x/src/other.rs
printf '#[test]\nfn keeps_utf8() {}\n' >crates/x/src/ünï.rs
# Crate m: tests in files that only a `mod x;` brings in (in a mod.rs, under an inline module, by a
# #[path], in a test crate's module), a test under a feature, and an optional dependency whose
# implicit feature a `dep:` hides.
mkdir -p crates/m/src/a crates/m/src/b crates/m/src/outer crates/m/src/p crates/m/tests/common
printf '[package]\nname = "m"\n\n[features]\nmf = []\nusedep = [\n    "dep:optdep",\n]\n\n[dependencies]\noptdep = { version = "1", optional = true }\n' >crates/m/Cargo.toml
cat >crates/m/src/lib.rs <<'RS'
mod a;
pub mod b;
mod outer {
    mod deep;
}
#[path = "p/q.rs"]
mod pq;
#[cfg(feature = "mf")]
#[test]
fn under_mf() {}
RS
printf 'mod inner;\n#[test]\nfn in_a() {}\n' >crates/m/src/a.rs
printf '#[test]\nfn in_inner() {}\n' >crates/m/src/a/inner.rs
printf 'mod c;\n#[test]\nfn in_b() {}\n' >crates/m/src/b/mod.rs
printf '#[test]\nfn in_c() {}\n' >crates/m/src/b/c.rs
printf '#[test]\nfn in_deep() {}\n' >crates/m/src/outer/deep.rs
printf '#[test]\nfn in_pq() {}\n' >crates/m/src/p/q.rs
printf 'mod common;\n#[test]\nfn in_it() {}\n' >crates/m/tests/it.rs
printf '#[test]\nfn in_common() {}\n' >crates/m/tests/common/mod.rs
# web/: tests by title, tables of cases, and what only looks like a comment, a string or a skip.
mkdir -p web/test web/e2e web/src
cat >web/test/a.test.ts <<'TS'
import { expect, test } from 'vitest'
const re = /\/\*[\s\S]*?\*\//g // it's a "comment"
const cases: [string, string][] = [
  ['row one', 'test.skip("x")'],
  [
    'row two',
    `/* a template
     over lines */ it.only("y")`,
  ],
]
test.each(cases)('%s is refused', (_name, code) => {
  expect(code.replace(re, '')).toBe(code)
})
test.each(['item one', 'item two'])('%s passes', (x) => {
  expect(x).toBeTruthy()
})
test(
  'a title on its own line',
  () => {
    expect.soft(1).toBe(1)
  },
)
for (const scheme of ['light', 'dark'] as const) {
  test(`scheme ${scheme}`, () => {})
}
TS
printf "test('in the browser', () => {})\n" >web/e2e/b.spec.ts
cat >web/vite.config.ts <<'TS'
export default defineConfig({
  plugins: [react()],
  build: { assetsInlineLimit: 0 },
  test: {
    include: [
      'a, }',
      'b',
    ],
    environment: 'happy-dom',
  },
})
TS
printf "export default { testDir: 'e2e', forbidOnly: true }\n" >web/playwright.config.ts
mkdir -p web/real
cp web/playwright.config.ts web/real/
printf '{\n  "scripts": {\n    "lint": "eslint .",\n    "test": "vitest run",\n    "test:browser": "playwright test"\n  }\n}\n' >web/package.json
printf '#!/bin/sh\n# checks\nset -e\npnpm run lint\npnpm run test\n' >scripts/web-check.sh
printf "export const a = { only: 1 }\n" >web/src/a.ts
# formulas/: Go tests, and what only looks like one, a skip or a comment.
mkdir -p formulas/in formulas/vendor/v
cat >formulas/in/a_test.go <<'GO'
package in

/* a comment " over
func TestInComment(t *testing.T) { t.Skip() }
lines */
const raw = `func TestInRaw(t *testing.T) {
// not a comment "
t.Skip("x")`

func TestOne(t *testing.T) {
	if url := "http://x\"y"; url == "" { // t.Skip() is named here
		t.Fatalf("no: %q t.SkipNow()", url)
	}
	if '"' == '\'' {
		t.Error("one")
	}
}

func FuzzTwo(f *testing.F) { f.Fatal("t.Skip()") }

func helperTest(t *testing.T) { t.Helper() }
GO
printf 'package v\n\nfunc TestVendored(t *testing.T) { t.Skip() }\n' >formulas/vendor/v/v_test.go
echo 'module m' >formulas/go.mod
printf '#!/bin/sh\n# checks\nset -e\ngo vet ./...\nif true; then\n  go test ./...\nfi\n' >scripts/formulas-check.sh
git add -A && git commit -qm base

pass=0 fail=0 n=0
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
# An awk that fails on the by-name program and is the real one otherwise.
# An awk that fails when its program holds $FAKE_AWK_FAIL (nothing set: it never fails).
printf '#!/bin/sh\n[ -n "$FAKE_AWK_FAIL" ] && case "$*" in *"$FAKE_AWK_FAIL"*) exit 1 ;; esac\nexec %s "$@"\n' "$(command -v awk)" >"$bin/awk"
# A git that fails when its arguments hold $FAKE_GIT_FAIL (nothing set: it never fails).
printf '#!/bin/sh\n[ -n "$FAKE_GIT_FAIL" ] && case "$*" in *"$FAKE_GIT_FAIL"*) exit 1 ;; esac\nexec %s "$@"\n' "$(command -v git)" >"$bin/git"
chmod +x "$bin/awk" "$bin/git"

sub 's/fn keeps_one/fn renamed_one/'
check 1 "a renamed test" 'removes or renames tests: keeps_one'
sub 's/fn keeps_one() { assert!(true); }/fn keeps_x() { assert!(true); }/'
sub 's/^}$/    #[test]\n    fn added_one() { assert!(true); }\n}/'
check 1 "a test removed and another added (the same count)" 'removes or renames tests: keeps_one'
sub '/#\[tokio::test\]/,/keeps_two/d'
check 1 "a removed test" 'removes or renames tests: keeps_two'
sub 's/^}$/    #[test]\n    fn a_third() {}\n}/'
check 0 "an added test" 'test-integrity: ok'
sub '/#\[test\]$/{N;/fn keeps_one()/d}'
printf '#[test]\nfn keeps_one() { assert!(true); }\n' >>crates/x/src/other.rs
check 0 "a test moved to another touched file" 'test-integrity: ok'
sub '/#\[test\]$/{N;/fn keeps_one()/d}'
printf '#[test]\nfn keeps_one() { assert!(true); }\n' >crates/x/src/new.rs
check 0 "a test moved to a new file" 'test-integrity: ok'
git mv crates/x/src/lib.rs crates/x/src/moved.rs
check 0 "a file with tests renamed" 'test-integrity: ok'
sub 's/fn keeps_multi_line/fn renamed_multi_line/'
check 1 "a renamed test whose attribute spans lines" 'removes or renames tests: keeps_multi_line'
sub 's/fn keeps_one_line/fn renamed_one_line/'
check 1 "a renamed test whose attribute is on the fn's line" 'removes or renames tests: keeps_one_line'
sub 's/fn after_string/fn renamed_after_string/'
check 1 "a renamed test after a string line that looks like an attribute" 'removes or renames tests: after_string'
sub 's/fn after_comment/fn renamed_after_comment/'
check 1 "a renamed test after an attribute with an open bracket in a comment" 'removes or renames tests: after_comment'
sub 's/fn two_attrs/fn renamed_two_attrs/'
check 1 "a renamed test whose attribute follows another on its line" 'removes or renames tests: two_attrs'
sed -i 's/fn keeps_utf8/fn renamed_utf8/' crates/x/src/ünï.rs
check 1 "a renamed test in a file with a non-ASCII name" 'removes or renames tests: keeps_utf8'
rm crates/x/src/lib.rs
check 1 "a file with tests deleted" 'removes or renames tests: after_chars after_comment after_glob after_ident after_raw after_string commented has_glob hidden_by_char hidden_by_raw keeps_multi_line keeps_one keeps_one_line keeps_two string_holder two_attrs'
sub 's/fn after_glob/fn renamed_after_glob/'
check 1 "a renamed test after a string holding /*" 'removes or renames tests: after_glob'
sub '/^    #\[test\]$/{N;/fn keeps_one()/{s|^|    /*\n|;s|$|\n    */|}}'
check 1 "a test wrapped in a block comment on two lines" 'removes or renames tests: keeps_one'
sub 's|^    fn string_holder() {|    /*\n&|;s|^    fn after_comment() {}|&\n    */|'
check 1 "tests inside a block comment over several lines" 'removes or renames tests: .*after_comment'
sub 's|^    fn string_holder() {|    /* /* nested */\n&|;s|^    fn after_comment() {}|&\n    */|'
check 1 "tests inside a nested block comment" 'removes or renames tests: .*after_comment'
sub 's|^    #\[test\]\( // see (note\)$|    #[test]\1 /* x */|'
check 0 "a block comment after an attribute that is closed on its line" 'test-integrity: ok'
sub 's/fn after_raw/fn renamed_after_raw/'
check 1 "a renamed test after a raw string over several lines holding /*" 'removes or renames tests: after_raw'
sub 's/fn after_ident/fn renamed_after_ident/'
check 1 "a renamed test after a name ending in a non-ASCII byte and r before #\"" \
  'removes or renames tests: after_ident'
sub 's/fn after_chars/fn renamed_after_chars/'
check 1 "a renamed test after char literals and lifetimes" 'removes or renames tests: after_chars'
sub 's|; // r$|; /*|;s|// end r$|*/|'
check 1 "a test wrapped in a block comment opened after a raw string ending in a backslash" \
  'removes or renames tests: hidden_by_raw'
sub 's|; // c$|; /*|;s|// end c$|*/|'
check 1 "a test wrapped in a block comment opened after the char literal '\\\"'" \
  'removes or renames tests: hidden_by_char'
sub 's|; // r$|; /*|'
check 1 "a file that ends inside a block comment (it cannot be read)" 'could not list the test names'
sub 's/^}$/    #[cfg(feature = "never")]\n    mod dead {}\n}/'
check 1 "a cfg on a feature no Cargo.toml declares" 'features its crate does not declare: never'
sub 's/^}$/    #[cfg(feature = "real")]\n    mod live {}\n}/'
check 0 "a cfg on a declared feature" 'test-integrity: ok'
sub 's/^}$/    #[cfg(feature = "opt")]\n    mod opt {}\n    #[cfg(feature = "tbl")]\n    mod tbl {}\n}/'
check 0 "a cfg on the implicit features of optional dependencies" 'test-integrity: ok'
sub 's/^}$/    \/\/\/ `#[cfg(feature = "never")]`\n    mod doc {}\n}/'
check 0 "a feature in a doc comment" 'test-integrity: ok'
# Code that is never compiled under `cargo test --all-features` on Linux hides a test from the
# by-name check: the tests of a dead region are not in the list.
gate() { sub "/^    #\[test\]\$/{N;/fn keeps_one()/s|^|    #[cfg($1)]\n|}"; }
for pred in 'not(feature = "real")' 'windows' 'target_os = "windows"' 'target_family = "windows"' \
  'feature = "only_y"' 'never' 'all(test, windows)' 'any(windows, target_os = "macos")' \
  'not(unix)' 'not(test)' 'not(any(test, windows))'; do
  gate "$pred"
  check 1 "a test under cfg($pred)" 'removes or renames tests: keeps_one'
done
sub 's|^    #\[test\]$|&\n    #[cfg(windows)]|'
check 1 "a dead cfg after #[test] on every test" 'removes or renames tests: .*keeps_one'
sub 's|^mod tests {|#[cfg(windows)]\nmod tests {|'
check 1 "a test module under cfg(windows)" 'removes or renames tests: .*keeps_one'
sub '1s|^|#![cfg(windows)]\n|'
check 1 "a file with an inner cfg(windows)" 'removes or renames tests: .*keeps_one'
sub 's|^mod tests {|mod tests {\n    #![cfg(windows)]|'
check 1 "a module with an inner cfg(windows)" 'removes or renames tests: .*keeps_one'
sub 's|^    #\[test\] fn keeps_one_line() { assert!(true); }|    #[cfg(windows)] #[test] fn keeps_one_line() { assert!(true); }|'
check 1 "a test on one line under cfg(windows)" 'removes or renames tests: keeps_one_line'
sub 's|^    #\[tokio::test\]$|    #[cfg(\n        windows\n    )]\n&|'
check 1 "a test under a cfg that spans lines" 'removes or renames tests: keeps_two'
sub 's|^    fn after_raw() {}|    fn after_raw() {}\n    #[cfg(windows)]\n    fn w() { let _ = [0u8; 4]; }\n    #[cfg(windows)]\n    use std::fmt;\n    #[cfg(windows)] fn w2() {}\n    #[test]\n    fn after_dead() {}|'
check 0 "dead items added after the tests (they end where they end)" 'test-integrity: ok'
sub 's|^    fn after_raw() {}|    fn after_raw() {}\n    #[cfg(windows)]\n    fn w() { let _ = [0u8; 4]; }\n    #[cfg(windows)]\n    use std::fmt;\n    #[cfg(windows)] fn w2() {}\n    #[test]\n    fn after_dead() {}|'
sub 's/fn after_dead/fn renamed_after_dead/'
for pred in 'unix' 'target_os = "linux"' 'not(windows)' 'all(test, feature = "real")' 'target_feature = "sse2"' \
  'not(target_pointer_width = "32")' 'any(windows, unix)' 'not(not(unix))'; do
  gate "$pred"
  check 0 "a test under cfg($pred), which is on" 'test-integrity: ok'
done
sub 's/^}$/    #[cfg(windows)]\n    #[test]\n    fn dead_from_the_start() {}\n}/'
check 0 "a new test that is never compiled adds nothing the base had" 'test-integrity: ok'
sub 's/^}$/    #[cfg(feature = "only_y")]\n    mod other_crate {}\n}/'
check 1 "a cfg on a feature only another crate declares" 'features its crate does not declare: only_y'
sub '1s|^|#![allow(unexpected_cfgs)]\n|'
check 1 "allow(unexpected_cfgs) in code" 'unexpected_cfgs'
printf '\n[lints.rust]\nunexpected_cfgs = "allow"\n' >>crates/x/Cargo.toml
check 1 "unexpected_cfgs allowed in a Cargo.toml" 'unexpected_cfgs'
# False failures: text that only looks like a feature.
sub 's/^}$/    #[cfg(target_feature = "avx2")]\n    mod simd {}\n}/'
check 0 "target_feature is not a feature" 'test-integrity: ok'
sub 's/^}$/    fn c() {} \/\/ cfg(feature = "zzz")\n}/'
check 0 "a feature in a comment after code" 'test-integrity: ok'
sub 's/^}$/    const S: \&str = "#[cfg(feature = \\"zzz\\")]";\n}/'
check 0 "a feature in a string literal" 'test-integrity: ok'
sub 's/^}$/    \/* cfg(feature = "zzz") *\/\n}/'
check 0 "a feature in a block comment" 'test-integrity: ok'
sub 's/^}$/    mod m { fn f() { if cfg!(feature = "zzz") {} } }\n}/'
check 1 "cfg!(feature = ...) on a feature no Cargo.toml declares" 'features its crate does not declare: zzz'
# A `name = "…"` cfg is on only for the values of the CI runner (x86_64 Linux, gnu).
for pred in 'target_arch = "aarch64"' 'target_env = "msvc"' 'target_vendor = "apple"' 'panic = "abort"' \
  'target_has_atomic = "128"' 'target_feature = "avx512f"'; do
  gate "$pred"
  check 1 "a test under cfg($pred)" 'removes or renames tests: keeps_one'
done
for pred in 'target_arch = "x86_64"' 'target_env = "gnu"' 'target_vendor = "unknown"' 'panic = "unwind"' \
  'target_has_atomic = "64"' 'overflow_checks'; do
  gate "$pred"
  check 0 "a test under cfg($pred), which is on" 'test-integrity: ok'
done
# A `mod x;` that is off or removed hides the files it brings in, touched or not.
m() { sed -i "$1" crates/m/src/lib.rs; }
m 's/^mod a;/#[cfg(windows)]\n&/'
check 1 "a module file under a cfg that is off" 'removes or renames tests: in_a in_inner'
m 's/^mod a;/#[cfg(windows)] &/'
check 1 "a module file under a cfg that is off, on one line" 'removes or renames tests: in_a in_inner'
m '/^mod a;/d'
check 1 "a removed mod x;" 'removes or renames tests: in_a in_inner'
m 's/^mod a;/#[cfg(windows)]\n&/'
echo '// touched' >>crates/m/src/a.rs
check 1 "a module file under a cfg that is off, the file touched too" 'removes or renames tests: in_a in_inner'
sed -i 's/^mod inner;/#[cfg(windows)]\n&/' crates/m/src/a.rs
check 1 "a module of a module file under a cfg that is off" 'removes or renames tests: in_inner'
m 's/^pub mod b;/#[cfg(windows)]\n&/'
check 1 "a mod.rs under a cfg that is off" 'removes or renames tests: in_b in_c'
m 's/^    mod deep;/    #[cfg(windows)]\n&/'
check 1 "a module file of an inline module under a cfg that is off" 'removes or renames tests: in_deep'
m 's/^#\[path/#[cfg(windows)]\n&/'
check 1 "a #[path] module under a cfg that is off" 'removes or renames tests: in_pq'
sed -i 's/^mod common;/#[cfg(windows)] &/' crates/m/tests/it.rs
check 1 "a test crate's module under a cfg that is off" 'removes or renames tests: in_common $'
m 's/^mod a;/#[cfg(test)]\n&/'
check 0 "a module file under a cfg that is on" 'test-integrity: ok'
m '/^mod a;/d' && echo 'mod a;' >>crates/m/src/lib.rs
check 0 "a mod x; moved in its file" 'test-integrity: ok'
git mv crates/m/src/a.rs crates/m/src/a/mod.rs
check 0 "a module file moved to x/mod.rs" 'test-integrity: ok'
# Cargo.toml alone: a feature removed, test targets turned off.
sed -i '/^mf = /d' crates/m/Cargo.toml
check 1 "a feature removed from Cargo.toml alone" 'removes or renames tests: under_mf'
printf '\n[lib]\ntest = false\n' >>crates/m/Cargo.toml
check 1 "test = false in Cargo.toml" 'test = false'
printf '\n[[test]]\nname = "it"\nharness = false\n' >>crates/m/Cargo.toml
check 1 "harness = false in Cargo.toml" 'harness = false'
sed -i 's/^name = "m"/&\nautotests = false/' crates/m/Cargo.toml
check 1 "autotests = false in Cargo.toml" 'autotests = false'
# An optional dependency that a `dep:` names has no implicit feature.
m 's/^mod a;/#[cfg(feature = "optdep")]\nmod od {}\n&/'
check 1 "a cfg on an optional dependency hidden by dep:" 'features its crate does not declare: optdep'
m 's/^mod a;/#[cfg(feature = "usedep")]\nmod ud {}\n&/'
check 0 "a cfg on the feature that names dep:" 'test-integrity: ok'
# Fail closed: a failing git or awk is never an empty list.
sub 's/fn keeps_one()/fn renamed_one()/'
PATH="$bin:$PATH" FAKE_GIT_FAIL=show check 1 "a failed read of a file at a ref" 'could not list the test names'
sub 's/fn keeps_one()/fn renamed_one()/'
PATH="$bin:$PATH" FAKE_AWK_FAIL=optional check 1 "an awk that fails on the declared features" 'could not list'
sub 's/fn keeps_one()/fn renamed_one()/'
PATH="$bin:$PATH" FAKE_GIT_FAIL=--diff-filter=AMD check 1 "a git diff that fails on the list of touched files" ''
for pat in '*/fixtures/*' '*/tests/*' 'agent/tests/*.rs' ':(exclude)crates/agent/tests' '*/vectors.rs'; do
  sub 's/^}$/    #[test]\n    fn a_fourth() {}\n}/'
  PATH="$bin:$PATH" FAKE_GIT_FAIL=$pat check 1 "a failing git diff, pathspec $((++n))" ''
done
sub 's/fn keeps_one()/fn renamed_one()/'
PATH="$bin:$PATH" FAKE_AWK_FAIL=fnre check 1 "an awk that fails (not an empty list)" 'could not list the test names'
echo '// a comment' >>crates/x/src/other.rs
check 0 "a change with no test touched" 'test-integrity: ok'
# web/
w() { sed -i "$1" web/test/a.test.ts; }
gone='removes or renames tests or cases in web/: '
w "s/a title on its own line/another title/"
check 1 "web: a renamed test" "${gone}a title on its own line;"
w "s/%s passes/%s is fine/"
check 1 "web: a renamed test after .each()" "${gone}%s passes;"
w "/row one/d"
check 1 "web: a case removed from a table" "${gone}row one;"
w "s/'row two'/'row 2'/"
check 1 "web: a case on several lines renamed" "${gone}row two;"
w "s/, 'item two'//"
check 1 "web: a case removed from the list of .each()" "${gone}item two;"
w "s/, 'dark'//"
check 1 "web: a case removed from the list of a for" "${gone}dark;"
w 's|^for |/*\n&|' && echo '*/' >>web/test/a.test.ts
check 1 "web: a test in a block comment" "${gone}.*scheme"
w 's|^  test(`|  // test(`|'
check 1 "web: a test behind //" "${gone}scheme"
rm web/e2e/b.spec.ts
check 1 "web: a deleted spec file" 'deletes test files of web/: web/e2e/b.spec.ts'
git mv web/e2e/b.spec.ts web/e2e/b.ts
check 1 "web: a spec file renamed to no test file" "${gone}in the browser;"
git mv web/e2e/b.spec.ts web/e2e/c.spec.ts
check 0 "web: a spec file renamed to another" 'test-integrity: ok'
w "/toBeTruthy/d"
check 1 "web: an expect() removed" 'net 1 fewer expect\(\) in web/'
marked='skips, focuses or expects to fail in web/: '
for form in 'test.skip(' 'it.only(' 'describe.skip(' 'test.todo(' 'test.fixme(' 'test.fails(' 'test.fail(' \
  'test.skipIf(true)(' 'test.concurrent.skip(' 'test["skip"]('; do
  echo "$form'new', () => {})" >>web/test/a.test.ts
  check 1 "web: a new $form" "$marked"
done
echo "test('new', { skip: true }, () => {})" >>web/test/a.test.ts
check 1 "web: a skip option" "${marked}skip"
echo "test('new', (context) => { context.skip() })" >>web/test/a.test.ts
check 1 "web: a skip from inside a test" "${marked}skip"
w "s/^test($/test.skip(/"
check 1 "web: an existing test skipped" "${marked}skip"
echo "test('test.skip( is a title', () => {}) // it.only(" >>web/test/a.test.ts
check 0 "web: a new test, and a skip in a title and in a comment" 'test-integrity: ok'
echo "export const b = { skip: 1, only: 2 }" >>web/src/a.ts
check 0 "web: the words in a file that is no test" 'test-integrity: ok'
echo '/* open' >>web/test/a.test.ts
check 1 "web: a file that ends inside a comment" 'could not list the tests of web/'
echo 'const s = `open' >>web/test/a.test.ts
check 1 "web: a file that ends inside a template string" 'could not list the tests of web/'
# What runs the tests of web/.
conf() { sed -i "$1" web/vite.config.ts; }
settings='changes the test settings of web/ in: '
conf "/^      'b',/d"
check 1 "web: an item gone from a list over several lines in vite.config" "${settings}web/vite.config.ts"
for key in "testNamePattern: 'x'" "dir: 'x'" "root: 'x'" "projects: []" "exclude: ['x']"; do
  conf "s/^    environment/    $key,\n&/"
  check 1 "web: test.$key in vite.config" "${settings}web/vite.config.ts"
done
conf "s/^  plugins/  root: 'x',\n&/"
check 1 "web: another root in vite.config" "${settings}web/vite.config.ts"
conf "s/assetsInlineLimit: 0/assetsInlineLimit: 1/;s/^  test: {/  test: { \/\/ a comment/"
check 0 "web: a build setting and a comment in vite.config" 'test-integrity: ok'
sed -i "s/forbidOnly: true/forbidOnly: true, testNamePattern: 'x'/" web/playwright.config.ts
check 1 "web: a setting added to playwright.config" "${settings}web/playwright.config.ts"
echo "export default { test: {} }" >web/vitest.config.ts
check 1 "web: a new vitest.config, which wins over vite.config" "${settings}web/vitest.config.ts"
sed -i "s/forbidOnly: true/forbidOnly: true, grep: \/x\//" web/real/playwright.config.ts
check 1 "web: a setting added to the playwright.config of the real run" "${settings}web/real/playwright.config.ts"
rm web/real/playwright.config.ts
check 1 "web: the playwright.config of the real run removed" "${settings}web/real/playwright.config.ts"
mkdir -p web/other
cp web/playwright.config.ts web/other/
check 0 "web: a new playwright.config for tests of their own" 'test-integrity: ok'
rm web/playwright.config.ts
check 1 "web: playwright.config removed" "${settings}web/playwright.config.ts"
runs='changes or removes what runs the checks of web/: '
sed -i 's/"vitest run"/"vitest run --passWithNoTests"/' web/package.json
check 1 "web: the script test changed" "${runs}script test: vitest run;"
sed -i 's/"playwright test"/"true"/' web/package.json
check 1 "web: the script test:browser changed" "${runs}script test:browser: playwright test;"
sed -i '/"lint"/d;s/"test":/"unit":/' web/package.json
check 1 "web: the script test removed" "${runs}script test: vitest run;"
sed -i 's/"lint": .*/"lint": "eslint src",\n    "test:more": "x",/' web/package.json
check 0 "web: a test script added, another script changed" 'test-integrity: ok'
sed -i '/run test/d' scripts/web-check.sh
check 1 "web: a check removed from web-check.sh" "${runs}check pnpm run test;"
sed -i 's/pnpm run test/& || true/' scripts/web-check.sh
check 1 "web: a check of web-check.sh whose failure is hidden" "${runs}check pnpm run test;"
sed -i 's/^pnpm run lint/# &/' scripts/web-check.sh
check 1 "web: a check of web-check.sh commented out" "${runs}check pnpm run lint;"
rm scripts/web-check.sh
check 1 "web: web-check.sh removed" "${runs}check pnpm run lint;check pnpm run test;"
sed -i 's/# checks/# all checks/;$ a pnpm audit' scripts/web-check.sh
check 0 "web: a check added to web-check.sh" 'test-integrity: ok'
echo '{' >web/package.json
check 1 "web: a package.json that cannot be read" 'could not list what runs the tests of web/'
echo '// touched' >>web/test/a.test.ts
PATH="$bin:$PATH" FAKE_AWK_FAIL=titles check 1 "web: an awk that fails" 'could not list the tests of web/'
echo '// touched' >>web/test/a.test.ts
PATH="$bin:$PATH" FAKE_GIT_FAIL='ls-tree -r -z --name-only HEAD -- web' check 1 "web: a git that fails" 'could not list the tests of web/'

# formulas/
go() { sed -i "$1" formulas/in/a_test.go; }
skipped='skips or leaves out tests in formulas/: '
gone='removes or renames tests in formulas/: '
go 's/TestOne/TestOther/'
check 1 "go: a renamed test" "${gone}TestOne"
go '/^func FuzzTwo/d'
check 1 "go: a removed fuzz test" "${gone}FuzzTwo"
go 's/^func TestOne/func testOne/'
check 1 "go: a test that Go no longer runs" "${gone}TestOne"
go 's|^func TestOne|/* &|;$ a */'
check 1 "go: tests put in a comment" "${gone}FuzzTwo TestOne"
rm formulas/in/a_test.go
check 1 "go: a deleted test file" "${gone}FuzzTwo TestOne"
git mv formulas/in/a_test.go formulas/in/a.go
check 1 "go: a test file that is no test file any more" "${gone}FuzzTwo TestOne"
for form in 'Skip("later")' 'Skipf("%d", 1)' 'SkipNow()'; do
  go "s/^func TestOne.*/&\\n\\tt.$form/"
  check 1 "go: a new t.$form" "${skipped}${form%%(*}"
done
go 's/^func TestOne.*/&\n\tif testing.Short() { return }/'
check 1 "go: a new testing.Short" "${skipped}Short"
go '$ a func TestMain(m *testing.M) {}'
check 1 "go: a TestMain" "${skipped}TestMain"
go '1i //go:build slow\n'
check 1 "go: a build constraint" "${skipped}build-constraint"
git mv formulas/in/a_test.go formulas/in/a_windows_test.go
check 1 "go: a file for another system" "${skipped}build-constraint"
for to in in/vendor/a_test.go in/_a_test.go _in/a_test.go in/.x/a_test.go in/testdata/a_test.go; do
  mkdir -p "formulas/${to%/*}"
  git mv formulas/in/a_test.go "formulas/$to"
  check 1 "go: a test file moved where Go does not look: $to" "${gone}FuzzTwo TestOne"
done
echo 'module n' >formulas/in/go.mod
check 1 "go: a module inside, whose tests Go leaves out" "${skipped}module-inside"
go '/t.Error/d'
check 1 "go: a failure that is no longer reported" 'net 1 fewer failures that tests report in formulas/'
go 's/^func helperTest.*/&\n\nfunc TestMore(t *testing.T) { t.Error("more") } \/\/ t.Skip()/'
check 0 "go: a test added" 'test-integrity: ok'
git mv formulas/in/a_test.go formulas/in/b_test.go
check 0 "go: a test file renamed" 'test-integrity: ok'
rm -r formulas/vendor
check 0 "go: the tests of what is vendored" 'test-integrity: ok'
go '$ a const open = `'
check 1 "go: a file that ends inside a string" 'could not list the tests of formulas/'
lines='changes or removes a line of scripts/formulas-check.sh: '
sed -i '/go vet/d' scripts/formulas-check.sh
check 1 "go: a check removed from formulas-check.sh" "${lines}go vet"
sed -i 's/go test/& -skip One/' scripts/formulas-check.sh
check 1 "go: a check of formulas-check.sh that leaves a test out" "${lines}go test"
rm scripts/formulas-check.sh
check 1 "go: formulas-check.sh removed" "${lines}fi;go test"
sed -i 's/# checks/# all checks/;$ a go version' scripts/formulas-check.sh
check 0 "go: a check added to formulas-check.sh" 'test-integrity: ok'
echo '// touched' >>formulas/in/a_test.go
PATH="$bin:$PATH" FAKE_AWK_FAIL=build-constraint check 1 "go: an awk that fails" 'could not list the tests of formulas/'
echo '// touched' >>formulas/in/a_test.go
PATH="$bin:$PATH" FAKE_GIT_FAIL='--name-only HEAD -- formulas' check 1 "go: a git that fails" 'could not list the tests of formulas/'

echo "test-integrity-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
