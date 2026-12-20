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
# and the fn may follow it there. A test in code that `cargo test --all-features` does not compile
# on Linux is not listed, so it is gone at HEAD like a deleted one: the item (or the block, for an
# inner `#![cfg(…)]`) that a `cfg(…)` off covers is skipped up to its closing brace or its `;`.
# A cfg is off by this table: `feature = "x"` is on only when the crate of the file (the nearest
# Cargo.toml) declares x; `test`, `unix`, `debug_assertions`, `true`, `target_os = "linux"`,
# `target_family = "unix"`, `target_pointer_width = "64"` and `target_endian = "little"` are on; any
# other bare name (`windows`, `never`, `miri`, …) is off; any other `name = "…"` is on; `any`,
# `all` and `not` combine. A cfg that cannot be read is off. Limit: a `mod x;` under an off cfg
# hides the file x.rs only if that file is touched too (the file's own tests are not followed).
# A file that ends inside a comment or a string, or a char literal that cannot be read, fails the
# function, as does a failure of git or awk (and so the check): a list that could not be made is
# never read as an empty one, or a short one.
# In `features` mode the function lists instead every `feature = "x"` of the code (not of
# comments or literals; `cfg!(…)` too) that the crate of the file does not declare.
feat_awk='
    /^\[/ {
      f = ($0 == "[features]"); d = ($0 ~ /dependencies\]$/); t = ""
      if (match($0, /dependencies\.[A-Za-z0-9_-]+\]$/)) t = substr($0, RSTART + 13, RLENGTH - 14)
    }
    (f || d && /optional[[:space:]]*=[[:space:]]*true/) && /^[A-Za-z0-9_-]+[[:space:]]*=/ {
      sub(/[[:space:]]*=.*/, ""); print
    }
    t != "" && /^optional[[:space:]]*=[[:space:]]*true/ { print t }'
crate_features() { # REF FILE: the features the crate of FILE declares at REF, one per line
  local d p
  d=$(dirname "$2")
  while :; do
    p=$d/Cargo.toml; [[ $d == . ]] && p=Cargo.toml
    if git cat-file -e "$1:$p" 2>/dev/null; then git show "$1:$p" | awk "$feat_awk"; return; fi
    [[ $d == . || $d == / ]] && return 0
    d=$(dirname "$d")
  done
}
scan() { # MODE REF FILE...: one name per line (MODE names or features)
  local mode=$1 ref=$2 f feats; shift 2
  for f in "$@"; do
    git cat-file -e "$ref:$f" 2>/dev/null || continue
    feats=" $(crate_features "$ref" "$f" | tr '\n' ' ') " || return 1
    git show "$ref:$f" | awk -v mode="$mode" -v feats="$feats" '
      # Comment depth `blk`, string state `str` (1 a string, 2 a raw string closed by `"` and
      # `hashes` hashes) carry over from line to line. A string is kept as `"N"`: S[N] is its text
      # (a raw string: empty), for the features of a cfg.
      function strip(s,    out, i, n, c, j) {
        out = ""; n = length(s)
        for (i = 1; i <= n; i++) {
          c = substr(s, i, 1)
          if (blk) {
            if (substr(s, i, 2) == "*/") { blk--; i++ } else if (substr(s, i, 2) == "/*") { blk++; i++ }
          } else if (str == 1) {
            if (c == "\\") { cur = cur substr(s, i, 2); i++ }
            else if (c == "\"") { str = 0; S[curi] = substr(cur, 1, 64) } else cur = cur c
          } else if (str == 2) {
            if (c == "\"" && substr(s, i + 1, hashes) == hashpat) { str = 0; i += hashes }
          } else if (c == "\"") { str = 1; cur = ""; curi = ++ns; S[ns] = ""; out = out "\"" ns "\""
          } else if (c == "r" && match(substr(s, i), /^r#*"/) && raw_start(s, i)) {
            str = 2; hashes = RLENGTH - 2; hashpat = substr(s, i + 1, hashes)
            S[++ns] = ""; out = out "\"" ns "\""; i += RLENGTH - 1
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
      # The features of the code that the crate does not declare (a name, or `(raw string)`).
      function refs(s,    k, v) {
        while (match(s, /(^|[^_A-Za-z0-9])feature[[:space:]]*=[[:space:]]*"[0-9]+"/)) {
          k = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
          sub(/^[^"]*"/, "", k); sub(/"$/, "", k); v = S[k]
          if (v == "") v = "(raw string)"
          if (!index(feats, " " v " ")) print v
        }
      }
      # The cfg predicate in P at pp: 1 when it is on, 0 when off; perr is set when it cannot be read.
      function ws() { while (substr(P, pp, 1) ~ /[ \t]/) pp++ }
      function ev(    id, c, r, v, k, n) {
        ws()
        if (!match(substr(P, pp), /^[A-Za-z_][A-Za-z0-9_]*/)) { perr = 1; return 0 }
        id = substr(P, pp, RLENGTH); pp += RLENGTH; ws(); c = substr(P, pp, 1)
        if (c == "(") {
          if (id != "all" && id != "any" && id != "not") { perr = 1; return 0 }
          pp++; n = 0; r = (id == "all")
          while (!perr) {
            ws()
            if (substr(P, pp, 1) == ")") { pp++; break }
            if (pp > length(P)) { perr = 1; break }
            v = ev()
            if (id == "all") r = r && v; else if (id == "any") r = r || v; else if (!n) r = !v
            n++; ws(); if (substr(P, pp, 1) == ",") pp++
          }
          return r ? 1 : 0
        }
        if (c == "=") {
          pp++; ws()
          if (!match(substr(P, pp), /^"[0-9]+"/)) { perr = 1; return 0 }
          k = substr(P, pp + 1, RLENGTH - 2); pp += RLENGTH; v = S[k]
          if (id == "feature") return index(feats, " " v " ") > 0 ? 1 : 0
          if (id == "target_os") return v == "linux"
          if (id == "target_family") return v == "unix"
          if (id == "target_pointer_width") return v == "64"
          if (id == "target_endian") return v == "little"
          return 1
        }
        return (id == "test" || id == "unix" || id == "debug_assertions" || id == "true") ? 1 : 0
      }
      # An attribute (all its text, strings as `"N"`): a `cfg(…)` that is off marks the next item
      # dead (pdead), or for `#![cfg(…)]` the block it is in.
      function cfg_attr_check(t,    off, rest) {
        off = 0; rest = t
        while (match(rest, /(^|[^_A-Za-z0-9])cfg[[:space:]]*\(/)) {
          P = substr(rest, RSTART + RLENGTH); pp = 1; perr = 0
          if (!ev() || perr) off = 1
          rest = substr(P, pp)
        }
        if (!off) return
        if (t ~ /^#!/) { if (!dead) { dead = 1; deadd = bd - 1; dseen = 1 } } else pdead = 1
      }
      # Braces and `;` of the code of a line: where a dead item ends (brace depth bd, bracket
      # depth pl; dseen: its `{` was seen). A dead item with no block ends at its `;` or at the
      # `}` that closes the block around it.
      function scan_line(s,    i, n, c) {
        n = length(s)
        for (i = 1; i <= n; i++) {
          c = substr(s, i, 1)
          if (c == "{") { bd++; if (dead && bd > deadd) dseen = 1 }
          else if (c == "}") { bd--; if (dead && ((dseen && bd <= deadd) || bd < deadd)) dead = 0 }
          else if (c == "(" || c == "[") pl++
          else if (c == ")" || c == "]") pl--
          else if (c == ";" && dead && !dseen && pl == deadpl) dead = 0
        }
      }
      BEGIN { fnre = "(^|[^A-Za-z0-9_])fn [A-Za-z0-9_]+" }
      { $0 = strip($0); sub(/^[[:space:]]+/, "") }
      mode == "features" { refs($0); next }
      adepth > 0 { atxt = atxt " " $0; adepth += nesting($0); if (adepth <= 0) cfg_attr_check(atxt); next }
      $0 == "" { next }
      /^#!?\[/ {
        if ($0 ~ /(^|[]][[:space:]]*)#\[([A-Za-z_]+::)*test([](]|$)/) pending = 1
        atxt = $0; adepth = nesting($0)
        if (adepth > 0) next
        cfg_attr_check(atxt)
        if ($0 !~ fnre) next
      }
      pdead { if (!dead) { dead = 1; deadd = bd; dseen = 0; deadpl = pl }; pdead = 0 }
      !dead && pending && match($0, fnre) {
        n = substr($0, RSTART, RLENGTH); sub(/.*fn /, "", n); print n
      }
      { pending = 0; scan_line($0) }
      END { if (blk || str) exit 1 }' || return 1
  done
}
# A list made by a process substitution would be empty when git fails: it goes through a file.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git diff -z --no-renames --name-only --diff-filter=AMD "$base" HEAD -- '*.rs' >"$tmp/touched"
mapfile -d '' -t touched <"$tmp/touched"
if (( ${#touched[@]} )); then
  if names_base=$(scan names "$base" "${touched[@]}") && names_head=$(scan names HEAD "${touched[@]}"); then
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
# Each git call is its own command, so a failing git stops the script and is not read as "no match".
ign_diff=$(git diff -U0 "$base" HEAD -- '*.rs' ':(exclude)crates/agent/tests/**')
ign=$(grep -E '^\+[^+]' <<<"$ign_diff" | grep -cE "$ig" || true)
(( ign > 0 )) && fail+=("adds $ign #[ignore] outside crates/agent/tests")
lab_diff=$(git diff -U0 "$base" HEAD -- 'crates/agent/tests/*.rs')
lab=$(grep -E '^\+[^+]' <<<"$lab_diff" | grep -E "$ig" | grep -vcE '(#\[ignore|ignore)[[:space:]]*=[[:space:]]*"needs' || true)
(( lab > 0 )) && fail+=("adds #[ignore] without a \"needs …\" reason")
# Code that never compiles hides a test, or whatever it guards.
off=$(grep -E '^\+[^+]' <<<"$diff" | grep -cE 'cfg\([[:space:]]*(any\([[:space:]]*\)|false|not\([[:space:]]*all\([[:space:]]*\)[[:space:]]*\))[[:space:]]*\)' || true)
(( off > 0 )) && fail+=("adds $off cfg(any()), cfg(not(all())) or cfg(false)")
# `allow(unexpected_cfgs)` (in code, or `unexpected_cfgs = "allow"` in a Cargo.toml) silences the
# compiler's own check of cfg names and features.
cfg_diff=$(git diff -U0 "$base" HEAD -- '*.rs' '*Cargo.toml' '.cargo/*')
allow=$(grep -E '^\+[^+]' <<<"$cfg_diff" | grep -vE '^\+[[:space:]]*(//|#[[:space:]])' \
  | grep -cE '(^|[^_A-Za-z])unexpected_cfgs' || true)
(( allow > 0 )) && fail+=("adds $allow mention(s) of unexpected_cfgs")
# A `feature = "name"` its crate's Cargo.toml does not declare (`feature = "never"`, or a feature of
# another crate) is never on. Declared are the keys under [features] and the optional dependencies
# (an implicit feature each; one written `{ …, optional = true }` on its line, or as a
# `[…dependencies.name]` table). Only the code is read (not comments or string literals: a test
# that holds another crate's code in a string, crates/torngatd/tests/store_sides.rs, names that
# crate's features); the check is of the references that HEAD has and the base did not.
if refs_base=$(scan features "$base" "${touched[@]}") && refs_head=$(scan features HEAD "${touched[@]}"); then
  unknown=$(comm -13 <(sort <<<"$refs_base") <(sort <<<"$refs_head") | sort -u | tr '\n' ' ')
  [[ -n "${unknown// /}" ]] && fail+=("adds cfg(feature = …) for features its crate does not declare: $unknown")
else
  fail+=("could not list the features of the code (git or awk failed)")
fi
# Known-answer vectors are only ever added to: no changed or deleted fixture file, and no removed
# line that holds a long hex string, a known-answer or vector test name, or any line of a
# vectors.rs, unless the same line is added back (a move; leading and trailing blanks do not count,
# so a re-indented line is the same line). A modified, deleted, renamed or type-changed fixture file
# needs the label.
git -c core.quotepath=off diff -z --name-only --diff-filter=MDRT "$base" HEAD -- \
  '*/fixtures/*' '*/vectors*/*' '*/testdata/*' >"$tmp/fx"
fx=$(tr '\0' ' ' <"$tmp/fx")
[[ -n "$fx" ]] && fail+=("changes or deletes known-answer fixtures: $fx")
kat='"[0-9a-fA-F]{32,}"|fn [a-z0-9_]*(known_answer|vector)'
trim() { sed -E 's/^([-+])[[:space:]]+/\1/; s/[[:space:]]+$//'; }
vec_diff=$(git diff -U0 "$base" HEAD -- '*/vectors.rs' '*known_answer*.rs')
gone=$({ grep -E '^-[^-]' <<<"$diff" | grep -E "$kat" || true
  grep -E '^-[^-]' <<<"$vec_diff" || true; } | trim | sort -u)
back=$(grep -E '^\+[^+]' <<<"$diff" | trim | sed 's/^+/-/' | sort -u || true)
lost=$(comm -23 <(printf '%s\n' "$gone") <(printf '%s\n' "$back") | grep -c . || true)
(( lost > 0 )) && fail+=("removes or changes $lost known-answer vector line(s)")
del=$(git diff --name-only --diff-filter=D "$base" HEAD -- '*/tests/*' 'tests/*')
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
