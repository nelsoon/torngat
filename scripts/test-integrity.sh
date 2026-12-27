#!/usr/bin/env bash
# Fails if the diff against a base ref weakens tests: fewer tests or asserts, a test name that is in
# the code the base compiles for tests in the crates the diff touches and no longer at HEAD (a
# removed or renamed test, even when another is added; a test under a cfg that is off, or behind a
# `mod x;` that is off or removed), new #[ignore] outside crates/agent/tests (also as
# cfg_attr(…, ignore), on one line or several), new #[should_panic]/todo!/unimplemented!, new
# cfg(any())/cfg(not(all()))/cfg(false) (code and tests that never compile), a new feature its
# crate does not declare, a new unexpected_cfgs, a new `test`, `harness` or `autotests = false` in
# a Cargo.toml, deleted test files, changed or deleted known-answer vectors (fixtures, testdata,
# vectors*/ directories, vectors.rs, long hex strings), or fewer default store-simulation seeds.
# In web/ (*.test.*, *.spec.*): the name of a test or of a case that is gone, fewer expect(), a new
# skip, only, todo, fixme or fails, a deleted test file, a change of the runners' test settings, or
# a test script of web/package.json or a line of scripts/web-check.sh changed or removed.
# In formulas/ (*_test.go, not vendor/): a test that is gone, a new skip, testing.Short, TestMain or
# build constraint, fewer reported failures, or a line of scripts/formulas-check.sh changed or removed.
# Usage: scripts/test-integrity.sh [base-ref]  (default origin/main)
# CI runs main's copy of this script (.github/workflows/test-integrity.yml), so a PR cannot weaken
# the checker that checks it; a change here takes effect for the PRs after it.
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
# `#[…::test]` fns at the base and at HEAD, as multisets (a test moved to another file, or in a
# renamed file, is the same name; a name in two modules counts twice), of the files that
# `cargo test --all-features` compiles in each crate the diff touches (one of its .rs files, or
# its Cargo.toml): the module tree from each root file of the crate (src/lib.rs, src/main.rs,
# src/bin/*, tests/*, benches/*, examples/*, build.rs) through every `mod x;` whose cfg is on (to
# x.rs or x/mod.rs, under the directory of a mod.rs or root file, or of a non-mod.rs file's own
# name, and of the inline modules around it; or its `#[path]`). A `mod x;` that is off or removed
# so takes all the tests of its files out at HEAD, touched or not. A touched .rs file that neither
# tree reaches (an `include!`, a target with its own `path` in the Cargo.toml) counts as compiled.
# Each line is first cut down to its code: comments (`//`, and `/* … */` nested and over several
# lines) are cut out, so a test wrapped in one is gone at HEAD; the text of string literals (over
# several lines too, raw strings `r#"…"#` with their hash count, byte and C strings) and of char
# literals (`'"'`, `'\"'`, `'\u{…}'`, non-ASCII) is cut to `""` and `''`, so nothing in a literal
# opens a comment or reads as an attribute. An attribute runs until its brackets balance; a test
# attribute may follow another on its line, and the fn (or any item) may follow it there. A test
# in code that `cargo test --all-features` does not compile on the CI runner (x86_64 Linux, gnu)
# is not listed, so it is gone at HEAD like a deleted one: the item (or the block, for an inner
# `#![cfg(…)]`) that a `cfg(…)` off covers is skipped up to its closing brace or its `;`.
# A cfg is off by this table: `feature = "x"` is on only when the crate of the file (the nearest
# Cargo.toml) declares x; `test`, `unix`, `debug_assertions`, `true`, `overflow_checks`,
# `target_thread_local` and the `name = "…"` in `on` below are on; any other bare name (`windows`,
# `never`, `miri`, …) and any other `name = "…"` (`target_arch = "aarch64"`, `panic = "abort"`,
# `target_has_atomic = "128"`, …) are off; `any`, `all` and `not` combine. A cfg that cannot be
# read is off. Limits: a `#[path]` on an inline module and a `cfg_attr(…, path = …)` are not
# followed (the default path is); an item on the line that closes an attribute over several lines
# is not read (rustfmt puts it on the next); a `cfg_attr(cond, cfg(off))` is read as a `cfg(off)`
# whatever cond is; only the first `mod` of a line is read (rustfmt puts each on its own line).
# A file that ends inside a comment or a string, or a char literal that cannot be read, fails the
# scan, as does a failure of git or awk (and so the check): a list that could not be made is never
# read as an empty one, or a short one.
# The scan lists too every `feature = "x"` of the code (not of comments or literals; `cfg!(…)` too)
# that the crate of the file does not declare.
feat_awk='
    /^[[:space:]]*#/ { next }
    /^\[/ {
      f = ($0 == "[features]"); d = ($0 ~ /dependencies\]$/); t = ""
      if (match($0, /dependencies\.[A-Za-z0-9_-]+\]$/)) t = substr($0, RSTART + 13, RLENGTH - 14)
    }
    # An optional dependency is an implicit feature, unless a feature names it as "dep:NAME".
    f {
      for (s = $0; match(s, /"dep:[A-Za-z0-9_-]+"/); s = substr(s, RSTART + RLENGTH))
        hid[substr(s, RSTART + 5, RLENGTH - 6)] = 1
    }
    (f || d && /optional[[:space:]]*=[[:space:]]*true/) && /^[A-Za-z0-9_-]+[[:space:]]*=/ {
      k = $0; sub(/[[:space:]]*=.*/, "", k); if (f) print k; else opt[k] = 1
    }
    t != "" && /^optional[[:space:]]*=[[:space:]]*true/ { opt[t] = 1 }
    END { for (k in opt) if (!(k in hid)) print k }'
crate_of() { # REF PATH: the directory of the nearest Cargo.toml above PATH at REF (. for the top)
  local d=$2 p
  while [[ $d != . && $d != / ]]; do
    d=$(dirname "$d"); p=$d/Cargo.toml; [[ $d == . ]] && p=Cargo.toml
    if git cat-file -e "$1:$p" 2>/dev/null; then echo "$d"; return; fi
  done
}
crate_features() { # REF DIR: the features the crate in DIR declares at REF, one per line
  local p=$2/Cargo.toml; [[ $2 == . ]] && p=Cargo.toml
  [[ -z $2 ]] || git show "$1:$p" | awk "$feat_awk"
}
declare -A isroot # the root files of the crate that walk is in
scan() { # REF FEATS FILE: a line per test name, `+PATH` per file a `mod x;` that is on may bring in,
  # `?NAME` per feature of the code its crate does not declare (FEATS: the declared ones)
  local ref=$1 feats=" $2 " f=$3 dir=. name=${3##*/}
  [[ $f != */* ]] || dir=${f%/*}
  local mdir=$dir
  [[ -n ${isroot[$f]-} || $name == mod.rs ]] || mdir=$dir/${name%.rs}
  git show "$ref:$f" | awk -v feats="$feats" -v mdir="$mdir" -v pdir="$dir" '
      # Comment depth `blk`, string state `str` (1 a string, 2 a raw string closed by `"` and
      # `hashes` hashes) carry over from line to line. A string is kept as `"N"`: S[N] is its text
      # (a raw string: empty), for the features of a cfg and a `#[path]`.
      function strip(s,    out, i, n, c, j) {
        out = ""; n = length(s)
        for (i = 1; i <= n; i++) {
          c = substr(s, i, 1)
          if (blk) {
            if (substr(s, i, 2) == "*/") { blk--; i++ } else if (substr(s, i, 2) == "/*") { blk++; i++ }
          } else if (str == 1) {
            if (c == "\\") { cur = cur substr(s, i, 2); i++ }
            else if (c == "\"") { str = 0; S[curi] = substr(cur, 1, 256) } else cur = cur c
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
      # The text after the attributes at the start of s ("" when there is none).
      function item(s,    i, n, d) {
        while (match(s, /^#!?\[/)) {
          n = length(s); d = 0
          for (i = RLENGTH; i <= n; i++) {
            if (substr(s, i, 1) == "[") d++; else if (substr(s, i, 1) == "]" && !--d) break
          }
          s = substr(s, i + 1); sub(/^[[:space:]]+/, "", s)
        }
        return s
      }
      # The features of the code that the crate does not declare (a name, or `(raw string)`).
      function refs(s,    k, v) {
        while (match(s, /(^|[^_A-Za-z0-9])feature[[:space:]]*=[[:space:]]*"[0-9]+"/)) {
          k = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
          sub(/^[^"]*"/, "", k); sub(/"$/, "", k); v = S[k]
          if (v == "") v = "(raw string)"
          if (!index(feats, " " v " ")) print "?" v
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
          return ((id "=" v) in on) ? 1 : 0
        }
        return (id == "test" || id == "unix" || id == "debug_assertions" || id == "true" ||
          id == "overflow_checks" || id == "target_thread_local") ? 1 : 0
      }
      # An attribute (all its text, strings as `"N"`): a `cfg(…)` that is off marks the next item
      # dead (pdead), or for `#![cfg(…)]` the block it is in; a `#[path = "…"]` is the file of
      # the next `mod x;` (mpath).
      function attr_check(t,    off, rest, k) {
        if (match(t, /^#\[[[:space:]]*path[[:space:]]*=[[:space:]]*"[0-9]+"/)) {
          k = substr(t, RSTART, RLENGTH); sub(/^[^"]*"/, "", k); sub(/"$/, "", k); mpath = S[k]
        }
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
      # A path without its `.` parts; a `..` takes away the part before it.
      function norm(p,    a, o, n, i, k) {
        n = split(p, a, "/"); k = 0
        for (i = 1; i <= n; i++) {
          if (a[i] == "" || a[i] == ".") continue
          if (a[i] == ".." && k && o[k] != "..") k--; else o[++k] = a[i]
        }
        p = o[1]; for (i = 2; i <= k; i++) p = p "/" o[i]
        return p
      }
      BEGIN {
        bd = pl = ni = 0 # numbers from the start (busybox awk compares an unset one as a string)
        fnre = "(^|[^A-Za-z0-9_])fn [A-Za-z0-9_]+"
        modre = "(^|[^A-Za-z0-9_])mod[[:space:]]+[A-Za-z0-9_]+[[:space:]]*[;{]"
        # The `name = "…"` cfgs that are on, on the CI runner (x86_64-unknown-linux-gnu).
        n = split("target_os=linux target_family=unix target_pointer_width=64 target_endian=little " \
          "target_arch=x86_64 target_env=gnu target_vendor=unknown panic=unwind " \
          "target_feature=fxsr target_feature=sse target_feature=sse2 target_abi=", a, " ")
        for (k = 1; k <= n; k++) on[a[k]] = 1
        n = split("8 16 32 64 ptr", a, " ")
        for (k = 1; k <= n; k++) {
          on["target_has_atomic=" a[k]] = 1; on["target_has_atomic_load_store=" a[k]] = 1
          on["target_has_atomic_equal_alignment=" a[k]] = 1
        }
      }
      { $0 = strip($0); sub(/^[[:space:]]+/, ""); refs($0) }
      adepth > 0 { atxt = atxt " " $0; adepth += nesting($0); if (adepth <= 0) attr_check(atxt); next }
      $0 == "" { next }
      /^#!?\[/ {
        if ($0 ~ /(^|[]][[:space:]]*)#\[([A-Za-z_]+::)*test([](]|$)/) pending = 1
        atxt = $0; adepth = nesting($0)
        if (adepth > 0) next
        attr_check(atxt)
        if (item($0) == "") next
      }
      pdead { if (!dead) { dead = 1; deadd = bd; dseen = 0; deadpl = pl }; pdead = 0 }
      !dead && pending && match($0, fnre) {
        n = substr($0, RSTART, RLENGTH); sub(/.*fn /, "", n); print n
      }
      # A `mod x;` that is on: the files it may bring in. An inline `mod x {` is a directory
      # for the ones in it, up to its closing brace.
      match($0, modre) {
        n = substr($0, RSTART, RLENGTH); c = substr(n, length(n)); sub(/[[:space:]]*.$/, "", n)
        sub(/.*mod[[:space:]]+/, "", n)
        if (c == "{") { im[++ni] = n; imd[ni] = bd }
        else if (!dead) {
          d = mdir; for (k = 1; k <= ni; k++) d = d "/" im[k]
          if (mpath != "") print "+" norm((ni ? d : pdir) "/" mpath)
          else { print "+" norm(d "/" n ".rs"); print "+" norm(d "/" n "/mod.rs") }
        }
      }
      { pending = 0; mpath = ""; scan_line($0); while (ni && bd <= imd[ni]) ni-- }
      END { if (blk || str) exit 1 }'
}
# The root files of a crate's targets, under its directory.
root_re='^/?(src/(lib|main)\.rs|(src/bin|tests|benches|examples)/[^/]+(\.rs|/main\.rs)|build\.rs)$'
walk() { # REF OUT DIR...: the files of the module trees of the crates in DIR... at REF to OUT.files
  # (NUL-separated), the lines scan gives for them to OUT.scan
  local ref=$1 out=$2 d f l feats; shift 2
  local -A seen=() here
  local -a queue
  : >"$out.files"; : >"$out.scan"
  for d in "$@"; do
    feats=$(crate_features "$ref" "$d" | tr '\n' ' ') || return 1
    git ls-tree -r -z --name-only "$ref" -- "$d" >"$tmp/ls" || return 1
    queue=(); isroot=(); here=()
    while IFS= read -r -d '' f; do
      here[$f]=1
      [[ ${f#"${d#.}"} =~ $root_re ]] || continue
      queue+=("$f"); isroot[$f]=1
    done <"$tmp/ls"
    while (( ${#queue[@]} )); do
      f=${queue[0]}; queue=("${queue[@]:1}")
      [[ -z ${seen[$f]-} ]] || continue
      seen[$f]=1
      [[ -n ${here[$f]-} ]] || git cat-file -e "$ref:$f" 2>/dev/null || continue
      printf '%s\0' "$f" >>"$out.files"
      scan "$ref" "$feats" "$f" >"$tmp/one" || return 1
      cat "$tmp/one" >>"$out.scan"
      while IFS= read -r l; do [[ $l != +* ]] || queue+=("${l#+}"); done <"$tmp/one"
    done
  done
}
# A list made by a process substitution would be empty when git fails: it goes through a file.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git diff -z --no-renames --name-only --diff-filter=AMD "$base" HEAD -- '*.rs' '*Cargo.toml' >"$tmp/touched"
mapfile -d '' -t changed <"$tmp/touched"
touched=()
for f in "${changed[@]}"; do [[ $f != *.rs ]] || touched+=("$f"); done
lists() { # REF OUT: walk for the crates of the changed files at REF
  local f crates
  : >"$tmp/crates"
  for f in "${changed[@]}"; do crate_of "$1" "$f" >>"$tmp/crates" || return 1; done
  sort -u -o "$tmp/crates" "$tmp/crates" || return 1
  mapfile -t crates <"$tmp/crates"
  walk "$1" "$2" "${crates[@]}"
}
declare -A placed
alone() { # REF OUT: the touched .rs files that neither tree reaches, scanned alone into OUT.scan
  local f feats
  for f in "${touched[@]}"; do
    [[ -z ${placed[$f]-} ]] && git cat-file -e "$1:$f" 2>/dev/null || continue
    feats=$(crate_features "$1" "$(crate_of "$1" "$f")" | tr '\n' ' ') || return 1
    scan "$1" "$feats" "$f" >>"$2.scan" || return 1
  done
}
place() { local f; while IFS= read -r -d '' f; do placed[$f]=1; done <"$1"; }
if (( ${#changed[@]} )); then
  if lists "$base" "$tmp/b" && lists HEAD "$tmp/h" && place "$tmp/b.files" && place "$tmp/h.files" &&
    alone "$base" "$tmp/b" && alone HEAD "$tmp/h"; then
    for r in b h; do
      grep -v '^[+?]' "$tmp/$r.scan" | sort >"$tmp/$r.names" || true
      grep '^?' "$tmp/$r.scan" | cut -c2- | sort >"$tmp/$r.feats" || true
    done
    gone_tests=$(comm -23 "$tmp/b.names" "$tmp/h.names" | tr '\n' ' ')
    [[ -n "${gone_tests// /}" ]] && fail+=("removes or renames tests: $gone_tests")
    # A `feature = "name"` its crate's Cargo.toml does not declare (`feature = "never"`, a feature
    # of another crate, or one the Cargo.toml no longer has) is never on. Declared are the keys
    # under [features] and the optional dependencies that no feature names as "dep:name" (an
    # implicit feature each; one written `{ …, optional = true }` on its line, or as a
    # `[…dependencies.name]` table). Only the code is read (not comments or string literals: a
    # test that holds another crate's code in a string, crates/torngatd/tests/store_sides.rs,
    # names that crate's features); the check is of the references that HEAD has and the base
    # did not.
    unknown=$(comm -13 "$tmp/b.feats" "$tmp/h.feats" | sort -u | tr '\n' ' ')
    [[ -n "${unknown// /}" ]] && fail+=("adds cfg(feature = …) for features its crate does not declare: $unknown")
  else
    fail+=("could not list the test names and features (git or awk failed)")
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
# A Cargo.toml key that turns a target's tests off, on its line or in an inline table.
toml_diff=$(git diff -U0 "$base" HEAD -- '*Cargo.toml')
targets_off=$(grep -E '^\+[^+]' <<<"$toml_diff" | grep -oE '(^\+|[{,])[[:space:]]*(test|harness|autotests)[[:space:]]*=[[:space:]]*false' \
  | sed -E 's/^[+{,][[:space:]]*//' | sort -u | tr '\n' ',' || true)
[[ -n "$targets_off" ]] && fail+=("turns tests off in a Cargo.toml: ${targets_off%,}")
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
# The tests of web/, by name as above. js_scan reads a whole file at a ref (so the layout does not
# matter), cuts comments out and strings to `"N"` (S[N] is the text), and prints a line per
#  - `=NAME`: the title of a test, it or describe (also after a modifier or an `.each(…)`), the
#    first string of every array (the name of a row in a table of cases), and every string of an
#    array given to `.each(` or to a `for (… of […])`;
#  - `+FORM`: a test skipped, focused or expected to fail, by a member (`test.skip`,
#    `context.skip()`, `test["skip"]`) or an option (`{ skip: true }`);
#  - `expect`: an `expect(`.
# Limits: a title that is not a string literal is not seen, nor is a change inside a case (its code,
# what it expects), nor a table cut at run time (`test.each(rows.slice(1))`); a quote in a regular
# expression or in JSX text reads as a string up to the end of its line, and a backtick there as a
# template string up to the next backtick, so what stands between is not seen; a test file moved to
# where no runner looks is not seen. A file that ends inside a comment or a template string fails
# the check.
# With WHAT it prints instead the settings of a runner, as one line of code without comments: all of
# the file (`all`), or the values of the keys `test` and `root` (`test`, for vite.config, which also
# builds). Limit: a setting that comes from a variable, a spread or another file is not followed.
js_scan() { # REF FILE [WHAT]
  git show "$1:$2" | awk -v what="${3-}" '
    { src = src $0 "\n" }
    END {
      n = length(src); code = ""; ns = 0
      for (i = 1; i <= n; i++) {
        c = substr(src, i, 1); two = substr(src, i, 2)
        if (two == "//") { while (substr(src, i, 1) != "\n") i++; code = code " " }
        else if (two == "/*") {
          if (!(j = index(substr(src, i + 2), "*/"))) exit 1
          i += j + 2; code = code " "
        } else if (c == "\\") i++ # in a regular expression
        else if (c == "\"" || c == "\047" || c == "`") {
          text = ""
          for (i++; i <= n; i++) {
            d = substr(src, i, 1)
            if (d == c || (d == "\n" && c != "`")) break
            if (d == "\\") { text = text d; d = substr(src, ++i, 1) }
            text = text (d == "\n" ? " " : d)
          }
          if (i > n) exit 1
          S[++ns] = text; code = code "\"" ns "\""
        } else code = code c
      }
      gsub(/[[:space:]]+/, " ", code)
      str = "\"[0-9]+\""; before = "(^|[^A-Za-z0-9_$.])"
      if (what == "all") print text_of(code)
      for (s = code; what == "test" && match(s, /[{,] ?(test|root) ?:/);) {
        t = substr(s, RSTART + 1, RLENGTH - 1); s = substr(s, RSTART + RLENGTH); depth = 0
        for (i = 1; i <= length(s); i++) { # up to the comma or the bracket that ends the value
          c = substr(s, i, 1)
          if (c ~ /[[({]/) depth++
          if (c ~ /[])}]/ && --depth < 0 || c == "," && !depth) break
        }
        print text_of(t substr(s, 1, i - 1)); s = substr(s, i)
      }
      if (what != "") exit
      words = "(skip|skipIf|runIf|only|todo|fixme|fails)"
      titles(before "(test|it|describe)( ?\\.[A-Za-z]+)* ?\\( ?" str) # test("title"
      titles("\\) ?\\( ?" str)                                        # .each(…)("title"
      titles("\\[ ?" str)                                             # ["first"
      # The strings after the first of a list of cases.
      for (s = code; match(s, "(\\.each ?\\(| of ) ?\\[ ?" str "( ?, ?" str ")+");) {
        t = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
        for (sub(str, "", t); match(t, str); t = substr(t, RSTART + RLENGTH))
          print "=" S[substr(t, RSTART + 1, RLENGTH - 2)]
      }
      marks("\\. ?" words "([^A-Za-z0-9_$]|$)")
      marks(before "(test|it) ?\\. ?fail ?\\(")
      marks("[{,] ?" words " ?[:,}]")
      for (i = 1; i <= ns; i++) if (S[i] ~ "^" words "$" && index(code, "[\"" i "\"]")) print "+" S[i]
      for (s = code; match(s, before "expect( ?\\.[a-z]+)* ?\\("); s = substr(s, RSTART + RLENGTH)) print "expect"
    }
    function text_of(s,    out) { # code with its strings back
      for (out = ""; match(s, str); s = substr(s, RSTART + RLENGTH))
        out = out substr(s, 1, RSTART) S[substr(s, RSTART + 1, RLENGTH - 2)] "\""
      return out s
    }
    function titles(re,    s, t) { # the string that ends each match of re
      for (s = code; match(s, re); s = substr(s, RSTART + RLENGTH)) {
        t = substr(s, RSTART, RLENGTH - 1); sub(/.*"/, "", t); print "=" S[t]
      }
    }
    function marks(re,    s, t) {
      for (s = code; match(s, re); s = substr(s, RSTART + RLENGTH)) {
        t = substr(s, RSTART, RLENGTH); gsub(/[^A-Za-z]/, "", t); print "+" t
      }
    }'
}
js_tests() { # REF OUT: the scans of the test files of web/ at REF, sorted
  local f
  git ls-tree -r -z --name-only "$1" -- web >"$tmp/ls" || return 1
  : >"$tmp/js"
  while IFS= read -r -d '' f; do
    [[ ! ${f##*/} =~ \.(test|spec)\. ]] || js_scan "$1" "$f" >>"$tmp/js" || return 1
  done <"$tmp/ls"
  sort "$tmp/js" >"$2"
}
if js_tests "$base" "$tmp/b.js" && js_tests HEAD "$tmp/h.js"; then
  gone_js=$(comm -23 "$tmp/b.js" "$tmp/h.js" | sed -n 's/^=//p' | tr '\n' ';')
  [[ -n "$gone_js" ]] && fail+=("removes or renames tests or cases in web/: $gone_js")
  marked=$(comm -13 "$tmp/b.js" "$tmp/h.js" | sed -n 's/^+//p' | tr '\n' ' ')
  [[ -n "$marked" ]] && fail+=("skips, focuses or expects to fail in web/: $marked")
  r=$(grep -cx expect "$tmp/b.js" || true); a=$(grep -cx expect "$tmp/h.js" || true)
  (( r > a )) && fail+=("net $((r - a)) fewer expect() in web/")
else
  fail+=("could not list the tests of web/ (git or awk failed, or a file ends inside a comment or a string)")
fi
js_del=$(git diff --name-only --diff-filter=D "$base" HEAD -- 'web/*.test.*' 'web/*.spec.*')
[[ -n "$js_del" ]] && fail+=("deletes test files of web/: $(tr '\n' ' ' <<<"$js_del")")
# What runs the tests of web/. js_runs prints `config FILE: SETTINGS` for the runners' configuration,
# which may not change at all; `script NAME: COMMAND` for each script of web/package.json with "test"
# in its name, and `check LINE` for each code line of scripts/web-check.sh, which may only be added
# to. Limit: a line added there that ends the script early or hides a failure is not seen.
js_runs() { # REF OUT
  local f
  git ls-tree -r -z --name-only "$1" -- web scripts/web-check.sh >"$tmp/ls" || return 1
  : >"$tmp/js"
  while IFS= read -r -d '' f; do
    case $f in
    web/vite.config.*) js_scan "$1" "$f" test | sed "s|^|config $f: |" ;;
    web/vitest.config.* | web/vitest.workspace.* | web/playwright.config.*)
      js_scan "$1" "$f" all | sed "s|^|config $f: |" ;;
    # Of tests of their own (web/real/), which run by that file's name alone: a new one changes no other.
    web/*/playwright.config.*)
      ! git cat-file -e "$base:$f" 2>/dev/null || js_scan "$1" "$f" all | sed "s|^|config $f: |" ;;
    web/package.json) git show "$1:$f" \
      | jq -r '.scripts // {} | to_entries[] | select(.key | contains("test")) | "script \(.key): \(.value)"' ;;
    scripts/web-check.sh) git show "$1:$f" | sed -nE 's/^[[:space:]]+//; /^(#|$)/!s/^/check /p' ;;
    esac >>"$tmp/js" || return 1
  done <"$tmp/ls"
  sort "$tmp/js" >"$2"
}
if ! git cat-file -e "$base:web" 2>/dev/null; then : # the change that brings web/ in
elif js_runs "$base" "$tmp/b.runs" && js_runs HEAD "$tmp/h.runs"; then
  runs=$(comm -3 "$tmp/b.runs" "$tmp/h.runs" | tr -d '\t' | sed -nE 's/^config ([^:]*):.*/\1/p' | sort -u | tr '\n' ' ')
  [[ -n "$runs" ]] && fail+=("changes the test settings of web/ in: $runs")
  runs=$(comm -23 "$tmp/b.runs" "$tmp/h.runs" | sed -nE '/^config /!p' | tr '\n' ';')
  [[ -n "$runs" ]] && fail+=("changes or removes what runs the checks of web/: $runs")
else
  fail+=("could not list what runs the tests of web/ (git, awk or jq failed)")
fi
# The tests of formulas/ (Go; where Go looks for them: not in vendor/, testdata/ or a path with a part
# that starts with "_" or "."), by name as above. go_scan reads a whole *_test.go at a ref,
# cuts comments, strings and characters out, and prints a line per
#  - `=NAME`: a func TestX, FuzzX, BenchmarkX or ExampleX;
#  - `+FORM`: a Skip, Skipf or SkipNow, a testing.Short, a TestMain (it can leave tests out), a build
#    constraint, or a file name that ends in the name of a system or a machine;
#  - `expect`: an Error, Errorf, Fatal, Fatalf, Fail or FailNow.
# Limits: a case of a table that is gone is not seen (the vectors and the official files are under
# testdata/, which may not change), nor a `return` at the start of a test, nor a new bound or count in
# one, nor an `init` that ends the program, a SkipNow reached through a variable, or a line added to the
# check script that undoes another. A file that ends inside a comment or a raw string fails the check.
go_scan() { # REF FILE
  git show "$1:$2" | awk -v file="${2##*/}" '
    /^\/\/(go:build| *\+build)/ { print "+build-constraint" }
    { src = src $0 "\n" }
    END {
      if (file ~ /_(aix|android|darwin|dragonfly|freebsd|illumos|ios|js|linux|netbsd|openbsd|plan9|solaris|wasip1|windows|386|amd64|arm|arm64|loong64|mips|mips64|mips64le|mipsle|ppc64|ppc64le|riscv64|s390x|wasm)_test\.go$/)
        print "+build-constraint"
      n = length(src); code = ""
      for (i = 1; i <= n; i++) {
        c = substr(src, i, 1); two = substr(src, i, 2)
        if (two == "//") { while (substr(src, i, 1) != "\n") i++; code = code "\n" }
        else if (two == "/*") {
          if (!(j = index(substr(src, i + 2), "*/"))) exit 1
          i += j + 2; code = code " "
        } else if (c == "`") {
          if (!(j = index(substr(src, i + 1), "`"))) exit 1
          i += j; code = code "\"\""
        } else if (c == "\"" || c == "\047") {
          for (i++; i <= n && (d = substr(src, i, 1)) != c; i++) {
            if (d == "\n") exit 1
            if (d == "\\") i++
          }
          code = code "\"\""
        } else code = code c
      }
      m = split(code, line, "\n")
      for (k = 1; k <= m; k++) {
        s = line[k]
        if (match(s, /^func (Test|Fuzz|Benchmark|Example)[A-Za-z0-9_]*\(/)) {
          name = substr(s, 6, RLENGTH - 6)
          print (name == "TestMain" ? "+" : "=") name
        }
        for (t = s; match(t, /\.(Skip|Skipf|SkipNow|Short)\(/); t = substr(t, RSTART + RLENGTH))
          print "+" substr(t, RSTART + 1, RLENGTH - 2)
        for (t = s; match(t, /\.(Error|Errorf|Fatal|Fatalf|Fail|FailNow)\(/); t = substr(t, RSTART + RLENGTH))
          print "expect"
      }
    }'
}
go_tests() { # REF OUT: the scans of the Go test files at REF, sorted, and what runs them: `check LINE`
  # for each code line of scripts/formulas-check.sh, which may only be added to
  local f
  git ls-tree -r -z --name-only "$1" -- formulas scripts/formulas-check.sh >"$tmp/ls" || return 1
  : >"$tmp/go"
  while IFS= read -r -d '' f; do
    case $f in
    formulas/go.mod | */vendor/* | */_* | */.* | */testdata/*) ;;
    */go.mod) echo "+module-inside" ;; # Go leaves out the tests under it
    *_test.go) go_scan "$1" "$f" ;;
    scripts/formulas-check.sh) git show "$1:$f" | sed -nE 's/^[[:space:]]+//; /^(#|$)/!s/^/check /p' ;;
    esac >>"$tmp/go" || return 1
  done <"$tmp/ls"
  sort "$tmp/go" >"$2"
}
if go_tests "$base" "$tmp/b.go" && go_tests HEAD "$tmp/h.go"; then
  gone_go=$(comm -23 "$tmp/b.go" "$tmp/h.go" | sed -n 's/^=//p' | tr '\n' ' ')
  [[ -n "$gone_go" ]] && fail+=("removes or renames tests in formulas/: $gone_go")
  marked=$(comm -13 "$tmp/b.go" "$tmp/h.go" | sed -n 's/^+//p' | tr '\n' ' ')
  [[ -n "$marked" ]] && fail+=("skips or leaves out tests in formulas/: $marked")
  r=$(grep -cx expect "$tmp/b.go" || true); a=$(grep -cx expect "$tmp/h.go" || true)
  (( r > a )) && fail+=("net $((r - a)) fewer failures that tests report in formulas/")
  runs=$(comm -23 "$tmp/b.go" "$tmp/h.go" | sed -n 's/^check //p' | tr '\n' ';')
  [[ -n "$runs" ]] && fail+=("changes or removes a line of scripts/formulas-check.sh: $runs")
else
  fail+=("could not list the tests of formulas/ (git or awk failed, or a file ends inside a comment or a string)")
fi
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
