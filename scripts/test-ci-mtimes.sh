#!/usr/bin/env bash
# Tests of scripts/ci-mtimes.sh (#330; docs/adlc-harness.md, "CI build cache"), in scratch git
# repositories cloned afresh at one path for each run, with target/ carried between runs by tar,
# as in CI. First the mtimes it gives back and the ones it sets new; then, with cargo on a small
# workspace, that an unchanged crate is not compiled again and that any content change is, also
# one made by a commit dated before the cache; last, changed copies of the script, each of which
# must fail a check. Needs git and cargo. Usage: scripts/test-ci-mtimes.sh
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
root=$PWD
S=$root/scripts/ci-mtimes.sh
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
unset CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR
g() { git -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"; }
W=$T/w # every run's checkout, always at this path (cargo's fingerprints hold it)

passes=0 fails=0
report() { # report WANT GOT LABEL
  if [ "$1" = "$2" ]; then passes=$((passes + 1)); echo "ok    $3"; else fails=$((fails + 1)); echo "FAIL  $3: expected '$1', got '$2'" >&2; fi
}
mt() { command find "./$1" -maxdepth 0 -printf '%T@'; } # mtime as find prints it, of the path itself
ns() { local t s f; t=$(mt "$1"); s=${t%.*} f=${t#*.}000000000; echo $((10#$s * 1000000000 + 10#${f:0:9})); }
checkout() { # checkout REPO REF [TAR]: a fresh clone at $W, and TAR's target/ put back
  cd "$T" && rm -rf "$W"
  g clone -q --no-checkout "$1" "$W"
  g -C "$W" checkout -q "$2"
  [ -z "${3:-}" ] || tar -C "$W" -xf "$3"
  cd "$W"
}
keep() { tar --posix -C "$W" -cf "$1" target; }
stamp() { tr '\0' '\n' <target/ci-mtimes | sed -n 's/^written //p'; }
restore() { "$S" restore >"$T/out" 2>&1 && echo 0 || echo $?; } # its exit status; output in $T/out
set_stamp() { mapfile -t -d '' rec <target/ci-mtimes && rec[1]="written $1" && printf '%s\0' "${rec[@]}" >target/ci-mtimes; }
snap() { command find . -mindepth 1 -path ./target -prune -o -path ./.git -prune -o -printf '%p %y %s %m %T@\n' | sort; }

# --- mtimes --------------------------------------------------------------------------------------
O=$T/o
mkdir -p "$O" && cd "$O" && g init -q -b main
mkdir -p dir/sub keep/deep gone add
for f in a.txt 'sp ace.txt' nön.txt $'new\nline.txt' ./-dash.txt dir/b.txt dir/sub/c.txt keep/d.txt \
  keep/deep/e.txt gone/e.txt gone/f.txt add/x.txt moved.txt dirty.txt deleted.txt exec.sh run.sh \
  $'tab\there.txt'; do
  printf '%s\n' "$f" >"$f"
done
chmod 755 exec.sh run.sh
ln -s a.txt link && ln -s a.txt link2
g add -A && g update-index --add --cacheinfo "160000,$(printf '%040d' 1),sub" && g commit -q -m one
c1=$(g rev-parse HEAD)
# Commits that change how unchanged blobs reach cargo: every path must be new.
commit() { g checkout -q -B "$1" "$c1" && eval "$2" && g add -A 2>/dev/null && g commit -q -m "$1" && g rev-parse HEAD; }
c_link=$(commit link 'ln -sfn dir/b.txt link2')
c_newlink=$(commit newlink 'ln -s keep/d.txt link3')
c_attr=$(commit attr 'echo "*.txt text eol=crlf" >.gitattributes')
g checkout -q main
# The second commit is dated 2001: before any cache. A change it makes must still count as new.
echo changed >dir/b.txt && chmod 644 exec.sh && g rm -q gone/e.txt
echo y >add/y.txt && g mv moved.txt renamed.txt && mkdir new && echo n >new/n.txt
g add -A && GIT_AUTHOR_DATE=@1000000000 GIT_COMMITTER_DATE=@1000000000 g commit -q -m two
c2=$(g rev-parse HEAD)

# Run 1, on main: no cache yet, then the manifest is written.
checkout "$O" "$c1"
before=$(snap)
report 0 "$(restore)" "no target/ at all: restore ends well"
report "$before" "$(snap)" "no target/ at all: no mtime changed"
grep -q 'no readable manifest' "$T/out" && r=said || r=silent
report said "$r" "no target/ at all: it says why it changed nothing"
before=$(snap) index=$(cksum <.git/index)
"$S" save >/dev/null
report "$before" "$(snap)" "save: nothing outside target/ changed"
report "$index" "$(cksum <.git/index)" "save: the git index is not written"
[ -s target/ci-mtimes ] && r=written || r=missing
report written "$r" "save: the manifest is in target/"
tr '\0' '\n' <target/ci-mtimes | grep -q $'\tsub$' && r=recorded || r=absent
report absent "$r" "save: a submodule entry is not recorded"
keep "$T/cache1.tar"
declare -A R=()
unchanged=(a.txt 'sp ace.txt' nön.txt $'new\nline.txt' $'tab\there.txt' -dash.txt link link2 run.sh dir/sub
  dir/sub/c.txt keep keep/d.txt keep/deep keep/deep/e.txt gone/f.txt add/x.txt)
for p in "${unchanged[@]}" dir/b.txt; do R[$p]=$(mt "$p"); done
S1=$(stamp)

run2() { # a pull request on c2, with the worktree changed after the checkout
  checkout "$O" "$c2" "$T/cache1.tar"
  echo edited >dirty.txt && rm deleted.txt && echo u >untracked.txt
  local u index p
  u=$(mt untracked.txt) index=$(cksum <.git/index)
  report 0 "$(restore)" "run 2: restore ends well"
  for p in "${unchanged[@]}"; do report "${R[$p]}" "$(mt "$p")" "unchanged, recorded mtime back: $(printf %q "$p")"; done
  for p in dir/b.txt exec.sh renamed.txt new new/n.txt add add/y.txt gone dir dirty.txt sub; do
    (($(ns "$p") > S1)) && r=new || r="$(mt "$p")"
    report new "$r" "not restored, set after the manifest's time: $p"
  done
  report "$u" "$(mt untracked.txt)" "an untracked file keeps its mtime"
  [ -e deleted.txt ] && r=made || r=absent
  report absent "$r" "a tracked file deleted in the worktree is not made again"
  report "$index" "$(cksum <.git/index)" "the git index is not written"
}
run2
(($(g log -1 --format=%ct "$c2") * 1000000000 < S1)) && r=older || r=newer
report older "$r" "the setup: commit two is dated before the manifest"
[ "${R[dir/b.txt]}" != "$(mt dir/b.txt)" ] && r=new || r=old
report new "$r" "changed by a commit dated before the cache: not the recorded mtime"

all_new() { # all_new LABEL REF [SETUP]: after the restore no tracked path keeps its recorded mtime
  checkout "$O" "$2" "$T/cache1.tar"
  eval "${3:-}"
  report 0 "$(restore)" "$1: restore ends well"
  local p r=new
  for p in a.txt keep/d.txt keep link; do (($(ns "$p") > S1)) || r="$p kept $(mt "$p")"; done
  report new "$r" "$1: every path is new"
}
inputs() {
  all_new "a symlink retargeted" "$c_link"
  all_new "a symlink added" "$c_newlink"
  all_new ".gitattributes added" "$c_attr"
  [[ $(od -c a.txt) == *'\r'* ]] && r=crlf || r=lf
  report crlf "$r" "the setup: with .gitattributes the unchanged blob is checked out with CRLF"
  all_new "info/attributes written" "$c1" 'echo "*.txt text eol=crlf" >.git/info/attributes'
  all_new "core.autocrlf set" "$c1" 'g config core.autocrlf true'
  all_new "core.eol set" "$c1" 'g config core.eol crlf'
  all_new "a filter set" "$c1" 'g config filter.x.clean cat'
  checkout "$O" "$c1" "$T/cache1.tar"
  g config user.name other
  report 0 "$(restore)" "another setting: restore ends well"
  report "${R[a.txt]}" "$(mt a.txt)" "another setting: unchanged files keep their mtime"
}
inputs

diagnostics() { # the log names the part of the inputs that moved, and never prints a token
  local f=$T/diag.out secret='AUTHORIZATION: basic c2VjcmV0dG9rZW4' a b i r
  part_fields() { sed -n 's/^ci-mtimes: inputs [0-9a-f]*: symlinks and attributes records \([0-9a-f]*\), info\/attributes \([0-9a-f]*\), settings \([0-9a-f]*\)$/\1 \2 \3/p' "$1"; }
  moved() { # moved: which of the three parts of $f differ from the array a
    local i
    read -r -a b <<<"$(part_fields "$f")"
    r=''
    for i in 0 1 2; do [[ ${a[i]-} == "${b[i]-}" ]] && r+=same, || r+=moved,; done
  }
  checkout "$O" "$c1" "$T/cache1.tar"
  g config 'http.https://example/.extraheader' "$secret"
  g config filter.x.clean cat
  "$S" save >"$f" 2>&1
  report 1 "$(part_fields "$f" | wc -l)" "save prints the three parts"
  a=$(part_fields "$f")
  grep -q 'setting file:.*filter.x.clean cat' "$f" && r=printed || r=silent
  report printed "$r" "save prints the origin of a hashed setting"
  grep -qi 'extraheader\|secret\|c2VjcmV0' "$f" && r=printed || r=hidden
  report hidden "$r" "save never prints http.*.extraheader"
  "$S" restore >"$f" 2>&1
  report 1 "$(part_fields "$f" | wc -l)" "restore prints the three parts"
  report "$a" "$(part_fields "$f")" "restore prints the parts the save printed"
  grep -qi 'extraheader\|secret\|c2VjcmV0' "$f" && r=printed || r=hidden
  report hidden "$r" "restore never prints http.*.extraheader"
  read -r -a a <<<"$a"
  g config core.eol crlf
  "$S" restore >"$f" 2>&1
  moved
  report same,same,moved, "$r" "a setting changed: only the settings part moved"
  grep -q 'setting file:.*core.eol crlf' "$f" && r=printed || r=silent
  report printed "$r" "a setting changed: the new setting is printed"
  g config --unset core.eol
  echo "*.txt text eol=crlf" >.git/info/attributes
  "$S" restore >"$f" 2>&1
  moved
  report same,moved,same, "$r" "info/attributes changed: only that part moved"
  rm .git/info/attributes
  ln -s keep/d.txt link3
  g add link3
  "$S" restore >"$f" 2>&1
  moved
  report moved,same,same, "$r" "a symlink added: only the records part moved"
}
diagnostics

# The inputs hash is the one earlier versions of the script wrote, so a saved manifest still matches.
known_hash() {
  local d=$T/kh r
  rm -rf "$d" && mkdir "$d" && cd "$d" && g init -q -b main
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  echo a >a.txt && ln -s a.txt l && echo '*.txt text' >.gitattributes && echo '*.x -text' >.git/info/attributes
  g config core.autocrlf true && g config filter.x.clean cat
  g add -A 2>/dev/null && g commit -q -m one
  "$S" save >/dev/null
  r=$(tr '\0' '\n' <target/ci-mtimes | sed -n 's/^inputs //p')
  unset GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM
  report 439680fe3a5d1ec39ad8f8dd3fcfdf4415135966729b5d12f1587ff0729fe10e "$r" "the inputs hash is the one saved before the parts were printed"
}
known_hash

# The order the settings are written in is no change: a runner image that writes /etc/gitconfig in
# another order must not make every path new. A changed value still does. The expected hash is a
# known answer for the sorted settings (key and value lines, C locale), added to the one above.
settings_order() {
  local d=$T/so r1 r2 r3
  rm -rf "$d" && mkdir "$d" && cd "$d" && g init -q -b main
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  echo a >a.txt && g add -A && g commit -q -m one
  g config filter.lfs.smudge 'git-lfs smudge' && g config filter.lfs.clean 'git-lfs clean' && g config core.eol lf
  "$S" save >/dev/null
  r1=$(tr '\0' '\n' <target/ci-mtimes | sed -n 's/^inputs //p')
  g config --unset-all filter.lfs.smudge && g config --unset-all filter.lfs.clean && g config --unset core.eol
  g config core.eol lf && g config filter.lfs.clean 'git-lfs clean' && g config filter.lfs.smudge 'git-lfs smudge'
  "$S" save >/dev/null
  r2=$(tr '\0' '\n' <target/ci-mtimes | sed -n 's/^inputs //p')
  g config filter.lfs.smudge 'git-lfs smudge2'
  "$S" save >/dev/null
  r3=$(tr '\0' '\n' <target/ci-mtimes | sed -n 's/^inputs //p')
  unset GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM
  report 0df3eba885f1de669fda2d9bdfe0563d74234306df61c6c635fa3d3e52a1bb43 "$r1" "the inputs hash of unsorted settings is the known one of the sorted ones"
  report "$r1" "$r2" "the same settings in another order: the same inputs hash"
  [[ $r3 != "$r1" ]] && r=moved || r=same
  report moved "$r" "a changed setting value: another inputs hash"
}
settings_order

# One key set twice: the last value wins, so the order of its lines is a change of setting.
same_key_order() {
  local d=$T/sk r1 r2 f=$T/sk.gitconfig
  rm -rf "$d" && mkdir "$d" && cd "$d" && g init -q -b main
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=$f
  echo a >a.txt && g add -A && g commit -q -m one
  printf '[core]\n\teol = crlf\n\teol = lf\n' >"$f"
  "$S" save >/dev/null
  r1=$(tr '\0' '\n' <target/ci-mtimes | sed -n 's/^inputs //p')
  printf '[core]\n\teol = lf\n\teol = crlf\n' >"$f"
  "$S" save >/dev/null
  r2=$(tr '\0' '\n' <target/ci-mtimes | sed -n 's/^inputs //p')
  unset GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM
  [[ $r1 != "$r2" ]] && r=differ || r=same
  report differ "$r" "one key set twice in two orders: another inputs hash"
}
same_key_order

race() { # the checkout is older than the manifest (a main run saved between checkout and restore)
  checkout "$O" "$c2" "$T/cache1.tar"
  local now
  now=$(date +%s%N)
  set_stamp "$now"
  report 0 "$(restore)" "checkout older than the manifest: restore ends well"
  (($(ns dir/b.txt) > now)) && r=new || r=old
  report new "$r" "checkout older than the manifest: a changed file is set after the manifest's time"
}
race

roundtrip() { # main saves after a restore; the next run of the same commit keeps every mtime
  checkout "$O" "$c2" "$T/cache1.tar"
  "$S" restore >/dev/null
  "$S" save >/dev/null
  keep "$T/cache2.tar"
  local b
  b=$(mt dir/b.txt)
  checkout "$O" "$c2" "$T/cache2.tar"
  report 0 "$(restore)" "round trip: restore ends well"
  grep -q ' 1 are new or changed' "$T/out" && r=none || r=$(cat "$T/out")
  report none "$r" "round trip: nothing new on the same commit but the submodule entry, never recorded"
  report "$b" "$(mt dir/b.txt)" "round trip: a changed file keeps the mtime of the run that saw it first"
  report "${R[keep/d.txt]}" "$(mt keep/d.txt)" "round trip: an older file keeps its first mtime"
}
roundtrip

manifests() { # a manifest it cannot trust: nothing changed
  local label edit before
  while IFS='|' read -r -u 3 label edit; do
    checkout "$O" "$c2" "$T/cache1.tar"
    eval "$edit"
    before=$(snap)
    report 0 "$(restore)" "$label: restore ends well"
    report "$before" "$(snap)" "$label: no mtime changed"
    [ -d target ] && r=kept || r=removed
    report kept "$r" "$label: target/ kept"
  done 3<<'CASES'
no manifest|rm target/ci-mtimes
a directory in its place|rm target/ci-mtimes && mkdir target/ci-mtimes
an empty manifest|: >target/ci-mtimes
another format version|sed -z -i 's/^torngat-ci-mtimes 2$/torngat-ci-mtimes 3/' target/ci-mtimes
the first format version|sed -z -i 's/^torngat-ci-mtimes 2$/torngat-ci-mtimes 1/' target/ci-mtimes
a damaged mtime|sed -z -i 's/^\(100644 [0-9a-f]*\) [0-9.]*\t/\1 x\t/' target/ci-mtimes
an unknown mode|sed -z -i 's/^100644 /100600 /' target/ci-mtimes
a record without a path|printf '100644 %040d 1.5\0' 0 >>target/ci-mtimes
a path twice|tr '\0' '\n' <target/ci-mtimes | grep -m1 $'\ta.txt$' | tr '\n' '\0' >>target/ci-mtimes
a cut manifest|truncate -s -3 target/ci-mtimes
no written line|sed -z -i '/^written /d' target/ci-mtimes
no inputs line|sed -z -i '/^inputs /d' target/ci-mtimes
CASES
}
manifests

missing_dir() { # save, with a tracked directory missing on disk: left out, no failure
  checkout "$O" "$c2" "$T/cache1.tar"
  rm -r keep
  "$S" save >"$T/out" 2>&1 && r=0 || r=$?
  report 0 "$r" "save with a tracked directory deleted: ends well"
  tr '\0' '\n' <target/ci-mtimes | grep -q $'\tkeep$' && r=recorded || r=absent
  report absent "$r" "save with a tracked directory deleted: it is not recorded"
}
missing_dir

clock() { # the clock is not later than the manifest's time: target/ removed, nothing else changed
  checkout "$O" "$c2" "$T/cache1.tar"
  set_stamp $(($(date +%s%N) + 3600000000000))
  local before
  before=$(snap)
  report 0 "$(restore)" "clock behind the manifest: restore ends well"
  [ -e target ] && r=kept || r=removed
  report removed "$r" "clock behind the manifest: target/ removed"
  report "$before" "$(snap)" "clock behind the manifest: no mtime changed"
}
clock

# --- cargo ---------------------------------------------------------------------------------------
C=$T/c
mkdir -p "$C" && cd "$C" && g init -q -b main
cp "$root/rust-toolchain.toml" .
printf '[workspace]\nresolver = "3"\nmembers = ["base", "mid", "app", "other", "gen", "inc"]\n' >Cargo.toml
crate() { # crate NAME KIND [DEP]
  mkdir -p "$1/src"
  printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2024"\n[dependencies]\n' "$1" >"$1/Cargo.toml"
  [ -z "${3:-}" ] || printf '%s = { path = "../%s" }\n' "$3" "$3" >>"$1/Cargo.toml"
  if [ "$2" = bin ]; then echo 'fn main() { mid::m(); }' >"$1/src/main.rs"; else echo "pub fn ${1:0:1}() {}" >"$1/src/lib.rs"; fi
}
crate base lib && crate mid lib base && crate app bin mid && crate other lib && crate gen lib && crate inc lib
echo 'pub const D: &str = include_str!("../data.txt");' >inc/src/lib.rs
echo a >inc/a.txt && echo b >inc/b.txt && ln -s a.txt inc/data.txt
echo 'pub fn m() { base::b() }' >mid/src/lib.rs
mkdir -p gen/data && echo one >gen/data/one.txt && echo two >gen/data/two.txt
echo 'fn main() { println!("cargo::rerun-if-changed=data"); }' >gen/build.rs
cargo generate-lockfile --offline -q
g add -A && g commit -q -m one
k1=$(g rev-parse HEAD)
branch() { # branch NAME DATE CHANGE: a commit on top of the first one; prints its id
  g checkout -q -B "$1" "$k1" && eval "$3" && g add -A
  GIT_AUTHOR_DATE=$2 GIT_COMMITTER_DATE=$2 g commit -q -m "$1" && g rev-parse HEAD
}
now=@$(date +%s) month_ago=@$(($(date +%s) - 30 * 86400))
k_other=$(branch other "$now" 'echo "pub fn o2() {}" >>other/src/lib.rs')
k_base=$(branch base "$now" 'echo "pub fn b2() {}" >>base/src/lib.rs')
k_old=$(branch old "$month_ago" 'echo "pub fn b3() {}" >>base/src/lib.rs')
k_add=$(branch add "$now" 'echo three >gen/data/three.txt')
k_rm=$(branch rm "$now" 'g rm -q gen/data/two.txt')
k_link=$(branch link "$now" 'ln -sfn b.txt inc/data.txt')
built() { cargo build --offline --workspace --color never 2>&1 | sed -n 's/^ *Compiling \([a-z]*\) .*/\1/p' | sort | tr '\n' ' '; }

checkout "$C" "$k1"
report "app base gen inc mid other " "$(built)" "cargo: the first run compiles every crate"
"$S" save >/dev/null
keep "$T/cargo.tar"
K1=$(stamp)
compiled() { # compiled WANT REF LABEL [SETUP]: what a run on REF compiles after the restore
  checkout "$C" "$2" "$T/cargo.tar"
  eval "${4:-}"
  "$S" restore >/dev/null
  report "$1" "$(built)" "cargo: $3"
}
compiled "" "$k1" "nothing changed: no crate compiled"
compiled "other " "$k_other" "a leaf crate changed: that crate only"
compiled "app base mid " "$k_base" "a crate below others changed: it and the crates above it"
compiled "app base mid " "$k_old" "changed by a commit dated a month before the cache: compiled"
compiled "gen " "$k_add" "a file added to a directory a build script watches: that crate"
compiled "gen " "$k_rm" "a file removed from a directory a build script watches: that crate"
link_cargo() {
  compiled "app base gen inc mid other " "$k_link" "an included symlink retargeted to an unchanged file: every crate"
}
link_cargo
compiled "app base gen inc mid other " "$k1" "manifest removed: every crate compiled, the build passes" 'rm target/ci-mtimes'
compiled "app base gen inc mid other " "$k1" "manifest damaged: every crate compiled, the build passes" 'truncate -s -3 target/ci-mtimes'
(($(g -C "$C" log -1 --format=%ct "$k_old") * 1000000000 < K1)) && r=older || r=newer
report older "$r" "cargo: the setup: the back-dated commit is older than the manifest"
# Controls: what the script prevents is real here.
checkout "$C" "$k1" "$T/cargo.tar"
report "app base gen inc mid other " "$(built)" "control: without the script, a fresh checkout compiles every crate"
checkout "$C" "$k_old" "$T/cargo.tar"
"$S" restore >/dev/null && touch -d "$month_ago" base/src/lib.rs
report "" "$(built)" "control: mtimes from commit dates keep main's stale object (the unsafe option)"

# --- the script changed: each copy must fail a check above ---------------------------------------
mutant() { # mutant LABEL CHECK SED-SCRIPT
  local m=$T/mutant.sh got=caught n
  sed -e "$3" "$S" >"$m" && chmod +x "$m"
  if cmp -s "$m" "$S"; then
    got="unchanged: the mutation does not apply"
  else
    n=$(S=$m fails=0 && $2 >/dev/null 2>&1 && echo "$fails") || n=
    case $n in 0) got="not caught by $2" ;; '' | *[!0-9]*) got="$2 stopped instead of failing a check" ;; esac
  fi
  cd "$root"
  report caught "$got" "mutant caught: $1"
}
mutant 'the blob id not compared' run2 's/\${man\[\$p\]-} == "\${cur\[\$p\]}"/-n ${man[$p]+x}/'
mutant 'the mode not compared' run2 's/\${man\[\$p\]-} == "\${cur\[\$p\]}"/${man[$p]#* } == "${cur[$p]#* }"/'
mutant 'a worktree change ignored' run2 's/ && -z \${dirty\[\$p\]+x}//'
mutant 'every directory restored' run2 's/ && -z \${moved\[\$p\]+x}//'
mutant 'symlinks followed' run2 's/touch -c -h -d/touch -c -d/'
mutant 'deleted files made again' run2 's/|| touch -c -h -- "\${fresh/|| touch -h -- "${fresh/'
mutant 'changed paths left at their checkout time' race '/|| touch -c -h -- "\${fresh/d'
mutant 'the inputs not compared' inputs 's/if \[\[ \$saved != "\$inputs" \]\]; then/if false; then/'
mutant 'symlinks left out of the inputs' inputs 's/\[\[ \$mode != 120000 \&\& /[[ /'
mutant '.gitattributes left out of the inputs' inputs 's/ \&\& \$p != \.gitattributes \&\& \$p != \*\/\.gitattributes//'
mutant 'info/attributes left out of the inputs' inputs '/|| cat -- "\$attributes"/d'
mutant 'the settings left out of the inputs' inputs '/git config --get-regexp/d'
mutant 'every setting printed, a token too' diagnostics 's/--show-origin --get-regexp "\$settings"/--show-origin --list/'
mutant 'the parts not printed' diagnostics '/^  parts$/d'
mutant 'the parts all hash the same file' diagnostics 's/<"\$tmp\/\$f"/<"$tmp\/inputs"/'
mutant 'the settings not sorted' settings_order 's/ | sort -s -k1,1 >"\$tmp\/config"/ >"$tmp\/config"/'
mutant 'the lines of one key sorted too' same_key_order 's/sort -s -k1,1/sort/'
mutant 'the inputs hash changed' known_hash 's/printf .\\0config\\0./printf "\\0config\\0\\n"/'
mutant 'a retargeted symlink in a crate kept' link_cargo 's/if \[\[ \$saved != "\$inputs" \]\]; then/if false; then/'
mutant 'deleted recorded paths not marked' run2 '/|| mark "\$p"; done$/d'
mutant 'an unchanged executable not restored' run2 's/=~ ^(100644|100755|120000)\$ /=~ ^(100644|120000)$ /'
mutant 'a directory missing on disk recorded anyway' missing_dir 's/do \[\[ -z \${mt\[\$p\]-} \]\] || printf .dir/do printf \x27dir/'
mutant 'no clock guard' clock 's/if ((now <= 10#\$stamp)); then/if false; then/'
mutant 'the format version not checked' manifests 's/\[\[ \$r == "\$version" \]\] ||/true ||/'
mutant 'a damaged record skipped' manifests 's/^      unusable "damaged manifest"; return 0$/      continue/'
mutant 'a cut manifest read anyway' manifests 's/\[\[ -z \$r \]\] || { unusable "damaged manifest (cut)"; return 0; }; false/false/'

echo "ci-mtimes: $passes passed, $fails failed"
((fails == 0))
