#!/usr/bin/env bash
# Test for the by-name check of scripts/test-integrity.sh: a scratch repository whose branches
# remove, rename, add and move tests (also to a new file, and with the file renamed), with the
# attribute on several lines, on the fn's own line, after another or before a comment, and in a
# file with a non-ASCII name; a test wrapped in a block comment, also one opened after a raw string
# ending in a backslash or after the char literal '\"'; a test after a raw string over several
# lines holding /*, after char literals and lifetimes, and after a name that ends in a non-ASCII
# byte and `r` before `#"`; a file that ends inside a comment; a feature no Cargo.toml declares,
# and features of optional dependencies; and an awk that fails.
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
echo 'fn other() {}' >crates/x/src/other.rs
printf '#[test]\nfn keeps_utf8() {}\n' >crates/x/src/ünï.rs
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
# An awk that fails on the by-name program and is the real one otherwise.
printf '#!/bin/sh\ncase "$*" in *fnre*) exit 1 ;; esac\nexec %s "$@"\n' "$(command -v awk)" >"$bin/awk"
chmod +x "$bin/awk"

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
check 1 "a cfg on a feature no Cargo.toml declares" 'features no Cargo.toml declares: never'
sub 's/^}$/    #[cfg(feature = "real")]\n    mod live {}\n}/'
check 0 "a cfg on a declared feature" 'test-integrity: ok'
sub 's/^}$/    #[cfg(feature = "opt")]\n    mod opt {}\n    #[cfg(feature = "tbl")]\n    mod tbl {}\n}/'
check 0 "a cfg on the implicit features of optional dependencies" 'test-integrity: ok'
sub 's/^}$/    \/\/\/ `#[cfg(feature = "never")]`\n    mod doc {}\n}/'
check 0 "a feature in a doc comment" 'test-integrity: ok'
sub 's/fn keeps_one()/fn renamed_one()/'
PATH="$bin:$PATH" check 1 "an awk that fails (not an empty list)" 'could not list the test names'
echo '// a comment' >>crates/x/src/other.rs
check 0 "a change with no test touched" 'test-integrity: ok'

echo "test-integrity-test: $pass passed, $fail failed"
[ "$fail" = 0 ]
