#!/usr/bin/env bash
# Table test for the release name rule and reading in image/build.sh and image/mkosi.postinst.chroot,
# with the same cases as the tests in api/src/release_name.rs. It runs the scripts' own functions
# (extracted from them, not copied), under a UTF-8 locale when one is installed: the rule must stay
# ASCII only whatever the locale.
# Usage: scripts/test-release-name.sh
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0

report() { # WANT GOT LABEL
  if [ "$2" = "$1" ]; then
    pass=$((pass + 1)); printf 'ok    %-4s %s\n' "$1" "$3"
  else
    fail=$((fail + 1)); printf 'FAIL  %-4s %s   (got %s)\n' "$1" "$3" "$2"
  fi
}

# The first UTF-8 locale other than C.UTF-8 (whose character classes are ASCII only).
utf8=$(locale -a 2>/dev/null | grep -iE '^[a-z]{2}_[A-Z]{2}\.utf-?8$' | head -n1 || true)
if [ -n "$utf8" ]; then
  export LC_ALL=$utf8
  # Without LC_ALL=C in the function, bash takes é for a letter here: the non-ASCII cases mean something.
  got=fail; [[ é =~ ^[A-Za-z]$ ]] && got=pass
  report pass "$got" "locale $utf8 takes é for [A-Za-z] (control)"
else
  echo "note: no UTF-8 locale besides C.UTF-8 is installed; the non-ASCII cases run in the default locale"
fi

# load FILE FUNCTION NEW-NAME: defines FUNCTION as FILE defines it (one line), named NEW-NAME, and
# checks that FILE calls it.
load() {
  local def got
  def=$(grep -E "^$2\(\) \{" "$1") || { report pass "fail: no $2 in $1" "$1 defines $2"; return; }
  [ "$(wc -l <<<"$def")" = 1 ] || { report pass "fail: more than one" "$1 defines $2 once"; return; }
  report pass pass "$1 defines $2"
  eval "${def/#$2()/$3()}"
  got=fail; grep -qE "^([^#]*[ (])?$2 \"\\$" "$1" && got=pass
  report pass "$got" "$1 calls $2"
}
load image/build.sh valid_release_name build_valid
load image/build.sh read_release_name build_read
load image/mkosi.postinst.chroot valid_release_name postinst_valid

# name WANT LABEL NAME: the rule in both scripts.
name() {
  local f got
  for f in build_valid postinst_valid; do
    got=fail; "$f" "$3" && got=pass
    report "$1" "$got" "$f: $2"
  done
}
a32=$(printf 'a%.0s' {1..32})
name pass '1 character' a
name pass '1 digit' 7
name pass '32 characters' "$a32"
name pass 'unnamed' unnamed
name pass 'letters, digits, . _ -' a.b_c-d
name fail 'empty' ''
name fail '33 characters' "${a32}a"
name fail 'leading .' .a
name fail 'leading -' -a
name fail 'leading _' _a
name fail 'space' 'a b'
name fail 'double quote' 'a"b'
name fail 'single quote' "a'b"
name fail 'dollar' 'a$b'
name fail 'non-ASCII letter after a letter' 'aé'
name fail 'non-ASCII letter alone' 'é'
name fail 'trailing newline' $'a\n'
name fail 'backslash n' 'a\n'

# manifest WANT-NAME|- LABEL BODY: image/build.sh's reading and rule on a manifest whose
# [workspace.metadata.torngat] section is BODY; - for refused.
manifest() {
  local m=$tmp/Cargo.toml got
  printf '[workspace]\nmembers = []\n\n[workspace.metadata.torngat]\n%s\n[other]\nx = 1\n' "$3" >"$m"
  got=$(build_read "$m")
  build_valid "$got" || got=-
  [ "$got" = "$1" ] && report pass pass "manifest: $2" || report pass "fail: $got" "manifest: $2"
}
manifest a 'plain' 'release-name = "a"'
manifest unnamed 'comment after the value' 'release-name = "unnamed" # a comment'
manifest a.b 'spaces around' '  release-name="a.b"  '
manifest "$a32" '32 characters' "release-name = \"$a32\""
manifest - '33 characters' "release-name = \"${a32}a\""
manifest - 'empty' 'release-name = ""'
manifest - 'leading .' 'release-name = ".a"'
manifest - 'leading -' 'release-name = "-a"'
manifest - 'leading _' 'release-name = "_a"'
manifest - 'space' 'release-name = "a b"'
manifest - 'dollar' 'release-name = "a$b"'
manifest - 'non-ASCII letter' 'release-name = "aé"'
manifest - 'backslash n' 'release-name = "a\n"'
manifest - 'single-quoted value' "release-name = 'a'"
manifest - 'text after the value' 'release-name = "a" trailing'
manifest - 'defined twice' $'release-name = "a"\nrelease-name = "b"'
manifest - 'other key' 'release-names = "a"'
manifest - 'missing' ''

echo "test-release-name: $pass passed, $fail failed"
[ "$fail" = 0 ]
