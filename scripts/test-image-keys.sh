#!/usr/bin/env bash
# Table test for the signing key checks of image/build.sh (--check-keys: no mkosi, no root), and for
# the full build's order (stub tools: nothing runs before the key checks passed). Every key is a
# throwaway one made in a temporary directory, and none is ever printed.
# Also, without a lab: image/check-usr.sh, which build.sh runs on the built /usr (the boot check's
# test switch only in a --dev image), image/check-cmdline.sh, which it runs on each UKI's command
# line, image/extract-initrd.py, which it runs on the UKI's initrd, and
# image/mkosi.extra/usr/lib/torngat/trial-boot (which boots are trial boots) and loader-var, on made-up
# inputs; and, with stand-ins for the tools they run, torngat-install-extension (the AppArmor
# profiles' step), apparmor-root and apparmor-load.
# Usage: scripts/test-image-keys.sh
set -euo pipefail
cd "$(dirname "$0")/.."
# Key directories are writable by their owner only, whatever the caller's umask (build.sh checks).
umask 022
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0 n=0
# The cases run a copy of build.sh in a tree of its own, with its own pin file (and, for the build
# order, a stub sysext/build.sh).
tree=$tmp/tree
build=$tree/image/build.sh pins=$tree/image/release/fingerprints
mkdir -p "$tree/image/release" "$tree/image/sysext"
cp Cargo.toml "$tree/"
cp image/build.sh "$tree/image/"

# pair DIR NAME SUBJECT [EXISTING-KEY]: DIR/NAME.{key,crt}; with EXISTING-KEY, a new certificate
# for that key.
pair() {
  local k=(-newkey rsa:2048 -nodes -keyout "$1/$2.key")
  [ -z "${4:-}" ] || k=(-key "$4")
  (umask 077 && openssl req -new -x509 "${k[@]}" -sha256 -days 30 -subj "$3" -out "$1/$2.crt" 2>/dev/null)
}
release() { pair "$1" signing "/CN=test release image signing" && pair "$1" pcr "/CN=test release pcr"; }
devpair() { pair "$1" dev-signing "/OU=development/CN=test image" && pair "$1" dev-pcr "/OU=development/CN=test pcr"; }
# new: a fresh directory for the next case, in $d.
new() { n=$((n + 1)); d=$tmp/$n; mkdir "$d"; }
fingerprint() { openssl x509 -in "$1" -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1; }
# pin_case: the pin file pins the case's release certificates (those that can be read), unless
# own_pins is set (the case wrote its own).
pin_case() {
  local f h
  [ -z "${own_pins:-}" ] || return 0
  : >"$pins"
  for f in signing pcr; do
    if h=$(fingerprint "$d/$f.crt"); then echo "$h  $f.crt" >>"$pins"; fi
  done
}
# check EXPECT(pass|fail) LABEL MESSAGE-PART [build.sh ARGS...]: also checks that a refused build
# left the key directory as it was.
check() {
  local want=$1 label=$2 part=$3 rc got err before
  shift 3
  pin_case
  before=$(ls -A "$d" 2>&1 || true)
  err=$("$build" --check-keys --keys "$d" "$@" 2>&1 >/dev/null) && rc=0 || rc=$?
  case $rc in 0) got=pass ;; 1) got=fail ;; *) got="exit-$rc" ;; esac
  if [ "$got" = fail ] && [[ $err != *"$part"* ]]; then got="fail with: $err"; fi
  if [ "$got" = fail ] && [ "$(ls -A "$d" 2>&1 || true)" != "$before" ]; then got="fail, but files changed"; fi
  report "$want" "$got" "$label"
}
# ok LABEL COMMAND...: an extra assertion on the last case's directory.
ok() {
  local label=$1 got=pass
  shift
  "$@" || got=fail
  report pass "$got" "$label"
}
report() { # WANT GOT LABEL
  if [ "$2" = "$1" ]; then
    pass=$((pass + 1)); printf 'ok    %-4s %s\n' "$1" "$3"
  else
    fail=$((fail + 1)); printf 'FAIL  %-4s %s   (got %s)\n' "$1" "$3" "$2"
  fi
}
subject() { openssl x509 -in "$1" -noout -subject -nameopt RFC2253; }
mode() { [ "$(stat -c %a "$1")" = "$2" ]; }

# The version is refused before any key is looked at (not a release version: the boot image name
# torngat_<version>.efi could not be read back by the node); one that is valid goes on.
new; release "$d"
check fail 'version 2026.1.0-rc1: refused' 'must be a release version' --version 2026.1.0-rc1
check fail 'version with a leading zero: refused' 'must be a release version' --version 2026.01.0
check fail 'version v2026.1.0: refused' 'must be a release version' --version v2026.1.0
check fail 'empty version: refused' 'must be a release version' --version ''
check pass 'version 2027.12.3: goes on' '' --version 2027.12.3

# Release builds: never create a key, never take a development one.
new
check fail 'release, no keys: refused, nothing created' 'never creates'
new; rmdir "$d"
check fail 'release, missing key directory: refused, not created' 'never creates'
new; pair "$d" signing "/CN=test release image signing"
check fail 'release, signing pair without PCR pair' 'pcr.key'
new; pair "$d" pcr "/CN=test release pcr"
check fail 'release, PCR pair without signing pair' 'signing.key'
new; release "$d"; rm "$d/signing.crt"
check fail 'release, key without certificate' 'need both'
new; release "$d"; devpair "$d"
check pass 'release, release pairs next to development pairs' ''
new; release "$d"
check pass 'release, release pairs only' ''
new; release "$d"; pair "$d" signing "/OU=development/CN=test image"
check fail 'release, signing certificate marked OU=development' 'is a development certificate'
new; release "$d"; pair "$d" pcr "/OU=development/CN=test pcr"
check fail 'release, PCR certificate marked OU=development' 'is a development certificate'
new; release "$d"; pair "$d" signing "/CN=Torngat development image signing"
check fail 'release, development in the common name (pairs made before OU=development)' \
  'is a development certificate'
new; devpair "$d"; for f in signing pcr; do cp "$d/dev-$f.key" "$d/$f.key"; cp "$d/dev-$f.crt" "$d/$f.crt"; done
check fail 'release, development pairs copied to the release names' 'is a development certificate'
new; release "$d"; devpair "$d"; pair "$d" signing "/CN=test release image signing" "$d/dev-signing.key"
cp "$d/dev-signing.key" "$d/signing.key"
check fail 'release, development key with a release-looking certificate' 'same key as'
new; release "$d"; devpair "$d"; pair "$d" pcr "/CN=test release pcr" "$d/dev-pcr.key"
cp "$d/dev-pcr.key" "$d/pcr.key"
check fail 'release, development PCR key with a release-looking certificate' 'same key as'
new; release "$d"; devpair "$d"; pair "$d" pcr "/CN=test release pcr" "$d/dev-signing.key"
cp "$d/dev-signing.key" "$d/pcr.key"
check fail 'release, development signing key as the PCR key' 'same key as'
new; release "$d"; pair "$d" pcr "/CN=test release pcr" "$d/signing.key"; cp "$d/signing.key" "$d/pcr.key"
check fail 'release, one key for signing and PCR policy' 'same key as'
new; release "$d"; pair "$d" other "/CN=test other"; cp "$d/other.key" "$d/signing.key"
check fail 'release, key that is not the certificate'"'"'s' 'is not the key of'
new; release "$d"; echo garbage >"$d/signing.crt"
check fail 'release, unreadable certificate' 'cannot read the certificate'
new; release "$d"; echo garbage >"$d/dev-signing.crt"
check fail 'release, unreadable development certificate next to it' 'cannot read the certificate'

# Development builds: create their pairs, take only development certificates.
new
check pass 'dev, no keys: pairs created' '' --dev
ok 'dev, created signing pair is marked' grep -q 'OU=development' <(subject "$d/dev-signing.crt")
ok 'dev, created PCR pair is marked' grep -q 'OU=development' <(subject "$d/dev-pcr.crt")
ok 'dev, created keys are mode 600' mode "$d/dev-signing.key" 600
ok 'dev, created PCR key is mode 600' mode "$d/dev-pcr.key" 600
ok 'dev, no release pair created' test ! -e "$d/signing.key" -a ! -e "$d/pcr.key"
sum=$(sha256sum "$d/dev-signing.crt" "$d/dev-pcr.crt")
check pass 'dev, second run' '' --dev
ok 'dev, second run keeps the pairs' test "$(sha256sum "$d/dev-signing.crt" "$d/dev-pcr.crt")" = "$sum"
check fail 'release, after a dev build in the same directory' 'never creates'
new; rmdir "$d"
check pass 'dev, missing key directory: created' '' --dev
new; devpair "$d"; release "$d"
check pass 'dev, development pairs next to release pairs' '' --dev
new; devpair "$d"; rm "$d/dev-pcr.crt"
check fail 'dev, PCR key without certificate: not made again' 'need both' --dev
new; pair "$d" dev-signing "/CN=Torngat development image signing"; pair "$d" dev-pcr "/OU=development/CN=test pcr"
check fail 'dev, signing pair made before OU=development' 'not a development certificate' --dev
new; pair "$d" dev-signing '/CN=test image\,OU=development'; pair "$d" dev-pcr "/OU=development/CN=test pcr"
check fail 'dev, OU=development only inside an escaped common name' 'not a development certificate' --dev
new; devpair "$d"; pair "$d" dev-pcr "/OU=development/CN=test pcr" "$d/dev-signing.key"
cp "$d/dev-signing.key" "$d/dev-pcr.key"
check fail 'dev, one key for signing and PCR policy' 'same key as' --dev
new; release "$d"; for f in signing pcr; do cp "$d/$f.key" "$d/dev-$f.key"; cp "$d/$f.crt" "$d/dev-$f.crt"; done
check fail 'dev, release pairs copied to the development names' 'not a development certificate' --dev
new; devpair "$d"; release "$d"; pair "$d" dev-signing "/OU=development/CN=test image" "$d/signing.key"
cp "$d/signing.key" "$d/dev-signing.key"
check fail 'dev, release key with a development certificate' 'same key as' --dev
new; devpair "$d"; pair "$d" other "/OU=development/CN=test other"; cp "$d/other.key" "$d/dev-pcr.key"
check fail 'dev, PCR key that is not the certificate'"'"'s' 'is not the key of' --dev

# Release certificate pins: these cases write the tree's pin file themselves (own_pins).
pinline() { echo "$(fingerprint "$d/$1.crt")  $1.crt"; } # NAME
new; release "$d"; { pinline signing; pinline pcr; } >"$pins"
own_pins=1 check pass 'pins, both certificates pinned' ''
new; release "$d"; pinline signing >"$pins"
own_pins=1 check fail 'pins, PCR certificate not pinned' 'pcr.crt (SHA-256'
new; release "$d"; : >"$pins"
own_pins=1 check fail 'pins, empty pin file' 'no pinned release certificates'
new; release "$d"; cp image/release/fingerprints "$pins"
own_pins=1 check fail 'pins, comments only (the committed file'"'"'s form)' 'no pinned release certificates'
new; release "$d"; rm "$pins"
own_pins=1 check fail 'pins, no pin file' 'cannot read'
new; mkdir "$d/other"; release "$d/other"; d=$d/other pinline signing >"$pins"; release "$d"; pinline pcr >>"$pins"
own_pins=1 check fail 'pins, signing pin of another certificate' 'signing.crt (SHA-256'
new; release "$d"; { pinline pcr | sed 's/pcr/signing/'; pinline signing | sed 's/signing/pcr/'; } >"$pins"
own_pins=1 check fail 'pins, each certificate pinned under the other'"'"'s name' 'is not pinned'
new; release "$d"; pin_case; pair "$d" signing "/CN=test release image signing" "$d/signing.key"
own_pins=1 check fail 'pins, new certificate for the pinned signing key' 'signing.crt (SHA-256'
new; release "$d"; { echo '# release pins'; echo; echo '   '; echo '  # indented'; pinline signing; printf '\t\n'; pinline pcr; } >"$pins"
own_pins=1 check pass 'pins, comment and blank lines skipped' ''
new; release "$d"; { pinline signing; printf '%s' "$(pinline pcr)"; } >"$pins"
own_pins=1 check pass 'pins, last line without a newline' ''
new; release "$d"; { pinline signing; pinline pcr; pinline signing; } >"$pins"
own_pins=1 check fail 'pins, a name pinned twice' 'line 3: not'
# malformed LABEL SED-EXPR: the PCR pin, then the signing pin changed by SED-EXPR (line 2).
malformed() {
  new; release "$d"; { pinline pcr; pinline signing | sed "$2"; } >"$pins"
  own_pins=1 check fail "pins, malformed line: $1" 'line 2: not'
}
malformed 'one space' 's/  / /'
malformed 'upper-case hex' 's/^[0-9a-f]*/\U&/'
malformed 'colons (openssl -fingerprint form)' 's/^\(..\)\(..\)/\1:\2:/'
malformed 'short hash' 's/^.//'
malformed 'unknown name' 's/signing\.crt$/other.crt/'
malformed 'path as name' 's/  /  keys\//'
malformed 'binary-mode marker' 's/  / */'
malformed 'trailing text' 's/$/ x/'
malformed 'carriage return' 's/$/\r/'
new; devpair "$d"; echo garbage >"$pins"
own_pins=1 check pass 'dev, pin file not read' '' --dev
new; release "$d"
build=$PWD/image/build.sh own_pins=1 check fail 'pins, the repository'"'"'s pin file: throwaway certificates refused' 'pinned'

# A certificate file is installed whole: it must be one PEM certificate (as openssl writes it), with
# nothing else in the file but whitespace around it. The pin is taken of the first certificate only.
new; release "$d"; pair "$d" other "/CN=test other"; cat "$d/other.crt" >>"$d/signing.crt"
check fail 'release, a second certificate after the pinned one' 'one PEM certificate'
new; release "$d"; echo 'trailing text' >>"$d/signing.crt"
check fail 'release, text after the certificate' 'one PEM certificate'
new; release "$d"; { echo 'leading text'; cat "$d/pcr.crt"; } >"$d/x" && mv "$d/x" "$d/pcr.crt"
check fail 'release, text before the PCR certificate' 'one PEM certificate'
new; release "$d"; printf '\0' >>"$d/signing.crt"
check fail 'release, a NUL byte after the certificate' 'one PEM certificate'
new; release "$d"; { printf '\n  \n'; cat "$d/signing.crt"; printf ' \n\n'; } >"$d/x" && mv "$d/x" "$d/signing.crt"
check pass 'release, whitespace around the certificate' ''
new; devpair "$d"; pair "$d" other "/OU=development/CN=test other"; cat "$d/other.crt" >>"$d/dev-pcr.crt"
check fail 'dev, a second certificate in the PCR certificate file' 'one PEM certificate' --dev

# The key directory: owned by root or the caller, writable by its owner only.
new; release "$d"; chmod 775 "$d"
check fail 'release, key directory writable by its group' 'writable by its owner only'
new; release "$d"; chmod 757 "$d"
check fail 'release, key directory writable by others' 'writable by its owner only'
new; devpair "$d"; chmod 770 "$d"
check fail 'dev, key directory writable by its group' 'writable by its owner only' --dev
new; release "$d"; chmod 700 "$d"
check pass 'release, key directory private to the caller' ''

err=$("$build" --check-keys --keys 2>&1 >/dev/null) && got=pass || got=fail
[[ $err == *'--keys needs a directory'* ]] || got="fail with: $err"
report fail "$got" '--keys without a directory'

# Build order: the full build (not --check-keys) of a copy of build.sh, in a tree with a stub
# sysext/build.sh, and stub tools first on PATH. Every stub logs its call; none signs anything.
stubs=$tmp/stubs calls=$tmp/calls
# A logged call that is part of the key checks: id, reading a certificate or a key's public half,
# the key files' owner and mode.
key_check='^(id |openssl (x509|pkey) |stat -c %u %a )'
# Found before the stubs are on PATH: the openssl and stat stubs run these.
real_openssl=$(command -v openssl) real_stat=$(command -v stat)
mkdir "$stubs"
: >"$tmp/torngatd"
cat >"$stubs/stub" <<'EOF'
#!/usr/bin/env bash
# Logs its call, then does the least the build needs to go on; the first check after mkosi (or, with
# --zfs, reading the modules runuser did not build) fails.
printf '%s\n' "${0##*/} $*" >>"$STUB_CALLS"
case ${0##*/} in
  id) echo 0 ;;
  openssl) exec "$REAL_OPENSSL" "$@" ;;
  # Owner and mode as build.sh reads them: from the table STUB_STATS ("PATH UID MODE" lines), else
  # root's, 755 for a directory and 600 for a file.
  stat)
    [ "$1 $2" = '-c %u %a' ] || exec "$REAL_STAT" "$@"
    shift 2
    for f; do
      s=$(awk -v f="$f" '$1 == f { print $2, $3 }' "$STUB_STATS")
      [ -n "$s" ] || if [ -d "$f" ]; then s='0 755'; else s='0 600'; fi
      echo "$s"
    done ;;
  build.sh) f=${0%/*}/platform.raw && : >"$f" && echo "$f" ;; # sysext/build.sh
  cert-to-efi-sig-list | sign-efi-sig-list) : >"${!#}" ;;
  # STUB_APPEND: a file that mkosi changes (as something running during the build could).
  mkosi) [ -z "$STUB_APPEND" ] || echo >>"$STUB_APPEND" ;;
  chown | runuser) ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$stubs/stub"
ln -s "$stubs/stub" "$tree/image/sysext/build.sh"
for t in id openssl stat chown mkosi systemd-repart sbsign sbverify sign-efi-sig-list \
  cert-to-efi-sig-list sfdisk jq mcopy objcopy runuser xz strip dpkg-query; do
  ln -s stub "$stubs/$t"
done
# order EXPECT(refused|signed) LABEL [build.sh ARGS...]: refused means build.sh failed having run
# nothing but the key checks (no key made either); signed means it went on to sign, and every key
# check (a key's public half, a certificate's fingerprint, owners and modes) came before its first
# other call but making a development pair (openssl req).
# stats ("PATH UID MODE" lines) is what stat says of those paths; append, a file mkosi changes;
# without_formulas=1: no formula program is given; without_pages=1: no pages of the web interface.
order() {
  local want=$1 label=$2 got rc first use last
  shift 2
  [ -n "${without_formulas:-}" ] || set -- --formulas "$tmp/formulas" "$@"
  [ -n "${without_pages:-}" ] || set -- --pages "$tmp/pages.tar" "$@"
  pin_case
  : >"$calls"
  printf '%s\n' "${stats:-}" >"$tmp/stats"
  PATH=$stubs:$PATH STUB_CALLS=$calls REAL_OPENSSL=$real_openssl REAL_STAT=$real_stat \
    STUB_STATS=$tmp/stats STUB_APPEND=${append:-} TMPDIR=$tmp SUDO_UID=65534 SUDO_GID=65534 SUDO_USER=nobody \
    "$build" --torngatd "$tmp/torngatd" --keys "$d" "$@" >/dev/null 2>&1 && rc=0 || rc=$?
  first=$(awk -v re="$key_check" '$0 !~ re { print NR; exit }' "$calls")
  use=$(awk -v re="$key_check" '$0 !~ re && !/^openssl req / { print NR; exit }' "$calls")
  last=$(awk '/^(openssl (pkey |x509 .*-outform DER)|stat -c %u %a )/ { n = NR } END { print n + 0 }' "$calls")
  if [ -z "$first" ]; then
    got=refused
    [ "$rc" != 0 ] || got='exit 0 without signing'
  elif [ -z "$use" ] || ((last == 0 || last > use)); then
    got="$(sed -n "${use:-$first}p" "$calls" | cut -d' ' -f1-2) called before a key check"
  elif grep -q '^sign-efi-sig-list ' "$calls" && grep -qE '^(mkosi|runuser) ' "$calls"; then
    got=signed
  else
    got="ran $(awk -v re="$key_check" '$0 !~ re { print $1 }' "$calls" | paste -sd' '), then stopped"
  fi
  report "$want" "$got" "$label"
}
new; release "$d"
order signed 'build order, release: key checks first, then signing'
# checked_first PATTERN: how many logged calls match PATTERN before the first call that is not a
# key check.
checked_first() { awk -v re="$key_check" -v p="$1" '$0 !~ re { exit } $0 ~ p' "$calls" | wc -l; }
ok 'build order, release: both certificates checked against the pins first' \
  test "$(checked_first '^openssl x509 .*-outform DER')" = 2
ok 'build order, release: goes on to the checks of the built image' grep -q '^sfdisk ' "$calls"
# The formula program (#561) is required, for the extension.
handed=$(grep '^build.sh ' "$calls")
ok 'extension, formula program given: handed over' grep -q "^build.sh .*--formulas $tmp/formulas " "$calls"
new; release "$d"
without_formulas=1 order refused 'build order, release, no formula program: nothing run'
new; devpair "$d"
without_formulas=1 order refused 'build order, dev, no formula program: nothing run' --dev
new; release "$d"
formulas=x without_formulas=1 order refused 'build order, release, formula program in the environment alone: nothing run'
# So are the pages (#558), for a release.
ok 'extension, pages given: handed over' eval '[[ $handed == *" --pages $tmp/pages.tar "* ]]'
new; release "$d"
without_pages=1 order refused 'build order, release, no pages: nothing run'
new; release "$d"
pages=x without_pages=1 order refused 'build order, release, pages in the environment alone: nothing run'
new; devpair "$d"
without_pages=1 order signed 'build order, dev, no pages: built without them' --dev
# The extension's own build, with a systemd-repart that lists what it is given.
mkdir "$tmp/repart"
cat >"$tmp/repart/systemd-repart" <<'EOF'
#!/usr/bin/env bash
for a; do case $a in --copy-source=*) cd "${a#*=}" && find . -type f >"$STUB_LIST" ;; esac; done
find . -printf '%y %m %P\n' >"$STUB_LIST.modes"
cp usr/share/torngat/web/sites.json "$STUB_LIST.sites" 2>/dev/null || true
EOF
chmod +x "$tmp/repart/systemd-repart"
printf 'void _start(void) { for (;;) {} }\n' >"$tmp/start.c"
gcc -static -nostdlib -o "$tmp/static" "$tmp/start.c"
gcc -shared -nostdlib -o "$tmp/dynamic" "$tmp/start.c"
# extension EXPECT(pass|fail) LABEL MESSAGE [ARGS...]: $list is what is in it.
list=$tmp/list
extension() {
  local want=$1 label=$2 part=$3 got=pass said
  shift 3
  rm -f "$list"
  said=$(PATH=$tmp/repart:$PATH STUB_LIST=$list image/sysext/build.sh --torngatd "$tmp/static" --version 1 \
    --key k --cert c --out "$tmp/ext" "$@" 2>&1) || got=fail
  [[ $said == *"$part"* ]] || got="$got without the message: $said"
  report "$want" "$got" "extension, $label"
}
formula_files() { grep -cE '/torngat-formulas(-conditions)?(\.service)?$|/doc/torngat-formulas/.*/LICENSE$' "$list" || true; }
formulas=x extension fail 'no formula program: refused' '--formulas is required'
ok 'extension, no formula program: nothing built' test ! -e "$list"
extension pass 'static formula program: built' '' --formulas "$tmp/static"
ok 'extension, static formula program: the other units are there' grep -q '/torngat-controller-tenant.service$' "$list"
ok 'extension, static formula program: it and its unit' \
  test "$(grep -cE '^\./usr/(bin/torngat-formulas|lib/systemd/system/torngat-formulas\.service)$' "$list")" = 2
ok 'extension, static formula program: its unit for conditions (#559)' \
  grep -qx './usr/lib/systemd/system/torngat-formulas-conditions.service' "$list"
ok 'extension, static formula program: a licence for each module' \
  test "$(formula_files)" = "$((3 + $(find formulas/vendor -name LICENSE | wc -l)))"
extension fail 'dynamic formula program: refused' 'is not a static program' --formulas "$tmp/dynamic"
ok 'extension, dynamic formula program: nothing built' test ! -e "$list"
extension fail 'formula program that is no program: refused' 'is not a static program' --formulas "$tmp/start.c"
extension fail 'formula program that is not there: refused' 'is not a static program' --formulas "$tmp/none"
# The pages: what build-pages.sh makes, and nothing else.
pages_with() { # NAME CONTENT-COMMAND: $tmp/pages.tar with what the command changes in a good one
  local at=$tmp/pages
  rm -rf "$at" "$tmp/pages.tar"
  mkdir -p "$at"/{licences,{sign-in,application}/assets}
  touch "$at"/{licences/{sign-in,application}.md,sign-in/{sign-in,sso}.html,application/index.html}
  touch "$at"/{sign-in,application}/assets/main-abcd_-12.js
  (cd "$at" && eval "$1")
  tar -C "$at" -cf "$tmp/pages.tar" .
}
web_files() { grep -E '^\./usr/share/(torngat/web|doc/torngat-pages)/' "$list" | sort | sed 's|^\./usr/share/||' | xargs; }
good_pages='doc/torngat-pages/application.md doc/torngat-pages/sign-in.md torngat/web/application/assets/main-abcd_-12.js torngat/web/application/index.html torngat/web/sign-in/assets/main-abcd_-12.js torngat/web/sign-in/sign-in.html torngat/web/sign-in/sso.html torngat/web/sites.json'
with_pages() { extension "$1" "$2" "$3" --formulas "$tmp/static" --pages "$tmp/pages.tar"; }
extension pass 'no pages: built without them' 'without the pages of the web interface' --formulas "$tmp/static"
ok 'extension, no pages: none in it' test -z "$(web_files)"
pages_with :
with_pages pass 'the pages: built' ''
ok 'extension, the pages: they and their licences' test "$(web_files)" = "$good_pages"
ok "extension, the pages: the repository's list and headers" cmp -s web/sites.json "$list.sites"
# As in a release, whose build hides what it makes from everybody else (build-image.sh).
umask 077
with_pages pass 'made under umask 077: built' ''
umask 022
ok 'extension, made under umask 077: folders 755, the two programs 755, every other file 644' \
  test "$(grep -vE '^(d 755 |f 644 |l )' "$list.modes" | LC_ALL=C sort | xargs)" = 'f 755 usr/bin/torngat-formulas f 755 usr/bin/torngatd'
while IFS='|' read -r label change; do
  pages_with "$change"
  with_pages fail "pages with $label: refused" 'no part of the pages'
  ok "extension, pages with $label: nothing built" test ! -e "$list"
done <<'EOF'
another file|touch more
a list and headers of its own|touch sites.json
a page more|touch application/sign-in.html
a page of the other site|touch application/sso.html
a file of another type|touch sign-in/assets/main-abcd_-12.html
an asset without a hash|touch sign-in/assets/main.js
a link|ln -s /etc/passwd sign-in/assets/more-abcd_-12.js
a hidden file|touch application/.vite
EOF
for gone in sign-in/sign-in.html sign-in/sso.html application/index.html licences/sign-in.md licences/application.md; do
  pages_with "rm $gone"
  with_pages fail "pages without $gone: refused" "has no $gone"
done
echo 'no archive' >"$tmp/pages.tar"
with_pages fail 'pages that are no archive: refused' 'tar'
new; release "$d"; : >"$pins"
own_pins=1 order refused 'build order, release, nothing pinned: nothing run'
new; release "$d"; pin_case; pair "$d" pcr "/CN=test release pcr" "$d/pcr.key"
own_pins=1 order refused 'build order, release, new certificate for the pinned PCR key: nothing run'
new; devpair "$d"
order signed 'build order, dev: key checks first, then signing' --dev
# A --dev build makes missing pairs: only in a key directory (or, if missing, the directory it would
# be made in) owned by root or the caller and writable by its owner only, checked before.
new
stats="$d 1000 700" order refused 'build order, dev, no pairs, key directory of another user: nothing made' --dev
ok 'build order, dev, key directory of another user: left empty' test -z "$(ls -A "$d")"
new
stats="$d 0 775" order refused 'build order, dev, no pairs, key directory writable by its group: nothing made' --dev
ok 'build order, dev, key directory writable by its group: left empty' test -z "$(ls -A "$d")"
new; rmdir "$d"
stats="$tmp 1000 700" order refused 'build order, dev, no key directory, parent of another user: nothing made' --dev
ok 'build order, dev, parent of another user: key directory not made' test ! -e "$d"
new; rmdir "$d"
stats="$tmp 65534 700" order signed 'build order, dev, no key directory, parent of the caller: pairs made, checked, then signing' --dev
ok 'build order, dev, parent of the caller: pairs made' test -s "$d/dev-signing.key" -a -s "$d/dev-pcr.crt"
new; rmdir "$d"
order signed 'build order, dev, no key directory, parent of root: pairs made, checked, then signing' --dev
new; release "$d"; pair "$d" other "/CN=test other"; cp "$d/other.key" "$d/signing.key"
order refused 'build order, key that is not the certificate'"'"'s: nothing run'
new; devpair "$d"; for f in signing pcr; do cp "$d/dev-$f.key" "$d/$f.key"; cp "$d/dev-$f.crt" "$d/$f.crt"; done
order refused 'build order, development pairs at the release names: nothing run'
new; release "$d"
append=$d/signing.crt order signed 'build order, certificate changed during the build: signing went on'
ok 'build order, certificate changed during the build: stopped before the checks of the built image' \
  test "$(grep -c '^sfdisk ' "$calls")" = 0
# The key directory (stat stub): root's or the caller's (SUDO_UID 65534), writable by its owner only.
new; release "$d"
stats="$d 0 775" order refused 'build order, key directory writable by its group: nothing run'
new; release "$d"
stats="$d 1000 700" order refused 'build order, key directory of another user: nothing run'
new; release "$d"
stats="$d 65534 700" order signed 'build order, key directory of the caller: key checks first, then signing'
new; release "$d"
stats="$d/signing.key 0 640
$d/pcr.key 0 640" order refused 'build order, --zfs, keys root'"'"'s but not mode 600: nothing run' --zfs
new; release "$d"
stats="$d/signing.key 1000 600
$d/pcr.key 1000 600" order refused 'build order, --zfs, keys mode 600 but not root'"'"'s: nothing run' --zfs
# With --zfs, code built as the caller runs during the build: it may not write a certificate, the key
# directory or any directory above it.
new; release "$d"
stats="$d/signing.crt 65534 644" order refused 'build order, --zfs, certificate of the caller: nothing run' --zfs
new; release "$d"
stats="$d/pcr.crt 0 664" order refused 'build order, --zfs, certificate writable by its group: nothing run' --zfs
new; release "$d"
stats="$d 65534 700" order refused 'build order, --zfs, key directory of the caller: nothing run' --zfs
new; release "$d"
stats="$tmp 65534 700" order refused 'build order, --zfs, directory above the keys of the caller: nothing run' --zfs
new; release "$d"
stats="/ 0 777" order refused 'build order, --zfs, / writable by others: nothing run' --zfs
new; release "$d"
order signed 'build order, --zfs, keys root'"'"'s with mode 600: key checks first, then signing' --zfs
ok 'build order, --zfs: owners and modes checked before the first other call' \
  test "$(checked_first '^stat -c %u %a ')" = 3
ok 'build order, --zfs: certificates and every directory up to / checked first' \
  test "$(checked_first "^stat -c %u %a $d/signing.crt $d/pcr.crt $d .* /\$")" = 1

# check-usr.sh on a made-up /usr: the switch, with the drop-in's own text from build.sh.
usr=$tmp/usr initrd=$tmp/initrd
sysusers_d=$usr/lib/systemd/system/systemd-sysusers.service.d
wdt=$initrd/usr/lib/modules/6.12.0-1-amd64/kernel/drivers/watchdog
usr_tree() {
  local m
  rm -rf "$usr" "$initrd"
  mkdir -p "$usr/lib/systemd/system.conf.d" "$usr/lib/systemd/system/torngat-boot-check.service.d" "$usr/share" \
    "$initrd/usr/lib/systemd/system.conf.d" "$wdt"
  printf '[Manager]\nRuntimeWatchdogSec=1min\n' >"$usr/lib/systemd/system.conf.d/80-torngat.conf"
  cp "$usr/lib/systemd/system.conf.d/80-torngat.conf" "$initrd/usr/lib/systemd/system.conf.d/"
  for m in iTCO_wdt sp5100_tco wdat_wdt i6300esb; do echo driver >"$wdt/$m.ko.xz"; done
  # The image's own hardening file, in both.
  mkdir -p "$usr/lib/sysctl.d" "$initrd/usr/lib/sysctl.d"
  cp image/mkosi.extra/usr/lib/sysctl.d/99-torngat-hardening.conf "$usr/lib/sysctl.d/"
  cp image/mkosi.extra/usr/lib/sysctl.d/99-torngat-hardening.conf "$initrd/usr/lib/sysctl.d/"
  # systemd-sysctl in the initrd; the image's own masks of the debug and tracing mounts in /usr.
  mkdir -p "$initrd/usr/lib/systemd/system" "$usr/lib/systemd/system"
  echo unit >"$initrd/usr/lib/systemd/system/systemd-sysctl.service"
  echo program >"$initrd/usr/lib/systemd/systemd-sysctl"
  cp -P image/mkosi.extra/usr/lib/systemd/system/sys-kernel-debug.mount \
    image/mkosi.extra/usr/lib/systemd/system/sys-kernel-tracing.mount "$usr/lib/systemd/system/"
  # The TPM's rule as Debian's tpm-udev ships it, and group tss in the root's template.
  mkdir -p "$usr/lib/udev/rules.d" "$usr/lib/torngat/root/etc"
  printf '%s\n' 'KERNEL=="tpm[0-9]*", TAG+="systemd", MODE="0660", OWNER="tss"' \
    'KERNEL=="tpmrm[0-9]*", TAG+="systemd", MODE="0660", OWNER="tss", GROUP="tss"' \
    >"$usr/lib/udev/rules.d/60-tpm-udev.rules"
  printf 'root:x:0:\ntss:x:101:\n' >"$usr/lib/torngat/root/etc/group"
  # systemd-sysusers as Debian wants it, with the image's own drop-in (#571).
  mkdir -p "$usr/lib/systemd/system/sysinit.target.wants" "$sysusers_d"
  ln -s ../systemd-sysusers.service "$usr/lib/systemd/system/sysinit.target.wants/"
  cp image/mkosi.extra/usr/lib/systemd/system/systemd-sysusers.service.d/10-torngat.conf "$sysusers_d/"
  # AppArmor (#144 step 1, S1-9b): the image's masks of Debian's unit, in /usr and in the root's
  # template; the library and the parser (stand-ins, where Debian puts them); the image's own
  # loader and root device units, their scripts and the parser's configuration.
  mkdir -p "$usr/lib/torngat/root/etc/systemd/system" "$usr/lib/x86_64-linux-gnu" "$usr/sbin"
  cp -P image/mkosi.extra/usr/lib/systemd/system/apparmor.service "$usr/lib/systemd/system/"
  cp -P image/mkosi.extra/etc/systemd/system/apparmor.service "$usr/lib/torngat/root/etc/systemd/system/"
  echo library >"$usr/lib/x86_64-linux-gnu/libapparmor.so.1.12.0"
  ln -s libapparmor.so.1.12.0 "$usr/lib/x86_64-linux-gnu/libapparmor.so.1"
  echo library >"$usr/lib/x86_64-linux-gnu/libbpf.so.1.5.0"
  echo '+SELINUX +BPF_FRAMEWORK' >"$usr/lib/x86_64-linux-gnu/libsystemd-shared-257.so"
  echo program >"$usr/sbin/apparmor_parser"
  for m in torngat-apparmor.service torngat-apparmor-root.service; do
    cp "image/mkosi.extra/usr/lib/systemd/system/$m" "$usr/lib/systemd/system/"
  done
  for m in apparmor-load apparmor-root apparmor-parser.conf; do
    cp "image/mkosi.extra/usr/lib/torngat/$m" "$usr/lib/torngat/"
  done
  # The loader's link from multi-user.target, as the image ships it (agent_unit.rs pins that one).
  mkdir -p "$usr/lib/systemd/system/multi-user.target.wants"
  ln -s ../torngat-apparmor.service "$usr/lib/systemd/system/multi-user.target.wants/torngat-apparmor.service"
}
# The text of the heredoc build.sh writes to TARGET (as its cat line names it).
build_heredoc() { # TARGET
  sed -n "/^  cat >\"\$extra\/usr\/$1\" <<.EOF.\$/,/^EOF\$/p" image/build.sh | sed '1d;$d'
}
dev_dropin() {
  build_heredoc '$dev_hook' >"$usr/lib/systemd/system/torngat-boot-check.service.d/50-dev-test.conf"
  # The AppArmor test switch and probe profile (#144 step 1, S1-9b), as build.sh --dev writes them.
  mkdir -p "$usr/lib/systemd/system/torngat-apparmor.service.d" "$usr/lib/torngat/apparmor-dev.d"
  build_heredoc '$aa_hook' >"$usr/lib/systemd/system/torngat-apparmor.service.d/50-dev-test.conf"
  build_heredoc '$aa_dev' >"$usr/lib/torngat/apparmor-dev"
  build_heredoc '$aa_probe' >"$usr/lib/torngat/apparmor-dev.d/torngat-agent-probe"
}
usr_check() { # WANT LABEL MODE
  local got=fail
  ! image/check-usr.sh "$3" "$usr" "$initrd" >/dev/null 2>&1 || got=pass
  report "$1" "$got" "$2"
}
usr_tree; dev_dropin
ok 'usr check, the drop-in text found in build.sh' grep -q 'torngat.test.boot-check=fail' \
  "$usr/lib/systemd/system/torngat-boot-check.service.d/50-dev-test.conf"
usr_check fail 'usr check, release, the dev drop-in in /usr: refused' release
usr_check pass 'usr check, dev, the dev drop-in in /usr' dev
usr_tree
usr_check pass 'usr check, release, no switch' release
usr_check fail 'usr check, dev, no switch: refused' dev
printf 'binary\0data torngat.test.boot-check=fail\0' >"$usr/share/other"
usr_check fail 'usr check, release, the switch in another file: refused' release
usr_tree; rm "$usr/lib/systemd/system.conf.d/80-torngat.conf"
usr_check fail 'usr check, no runtime watchdog: refused' release
usr_tree; rm "$initrd/usr/lib/systemd/system.conf.d/80-torngat.conf"
usr_check fail 'usr check, no runtime watchdog in the initrd: refused' release
hard=lib/sysctl.d/99-torngat-hardening.conf
usr_tree; rm "$usr/$hard"
usr_check fail 'usr check, no hardening sysctl file in /usr: refused' release
usr_tree; rm "$initrd/usr/$hard"
usr_check fail 'usr check, no hardening sysctl file in the initrd: refused' release
usr_tree; sed -i 's/^kernel.yama.ptrace_scope = 3$/kernel.yama.ptrace_scope = 1/' "$usr/$hard" "$initrd/usr/$hard"
usr_check fail 'usr check, ptrace scope 1 in both: refused' release
usr_tree; sed -i '/^kernel.kexec_load_disabled/d' "$initrd/usr/$hard"
usr_check fail 'usr check, the initrd'"'"'s hardening file not the same: refused' release
usr_tree; printf 'kernel.yama.ptrace_scope = 1\n' >"$usr/lib/sysctl.d/50-other.conf"
usr_check fail 'usr check, another file sets the ptrace scope in /usr: refused' release
usr_tree; printf -- '-kernel/yama/ptrace_scope=1\n' >"$initrd/usr/lib/sysctl.d/50-other.conf"
usr_check fail 'usr check, another file sets the ptrace scope in the initrd (slashes, "-"): refused' release
usr_tree; printf 'kernel.yama.ptrace_scope = 3\n' >>"$usr/$hard"; cp "$usr/$hard" "$initrd/usr/$hard"
usr_check fail 'usr check, a second ptrace scope line in the hardening file: refused' release
usr_tree; printf 'kernel.kptr_restrict = 2' >"$usr/lib/sysctl.d/10-no-newline.conf"
printf 'kernel.yama.ptrace_scope = 1\n' >"$usr/lib/sysctl.d/20-other.conf"
usr_check fail 'usr check, a scope line after a file without a final newline: refused' release
usr_tree; printf 'kernel.kptr_restrict = 2\n' >"$usr/lib/sysctl.d/50-other.conf"
usr_check pass 'usr check, another sysctl file without the ptrace scope' release
for f in lib/systemd/system/systemd-sysctl.service lib/systemd/systemd-sysctl; do
  usr_tree; rm "$initrd/usr/$f"
  usr_check fail "usr check, no /usr/$f in the initrd: refused" release
  usr_tree; : >"$initrd/usr/$f"
  usr_check fail "usr check, an empty /usr/$f in the initrd: refused" release
done
for mnt in sys-kernel-debug.mount sys-kernel-tracing.mount; do
  usr_tree; rm "$usr/lib/systemd/system/$mnt"
  usr_check fail "usr check, no mask $mnt in /usr: refused" release
  usr_tree; rm "$usr/lib/systemd/system/$mnt"; echo "[Mount]" >"$usr/lib/systemd/system/$mnt"
  usr_check fail "usr check, $mnt a unit, not a mask: refused" release
done
usr_tree; rm "$usr/lib/udev/rules.d/60-tpm-udev.rules"
usr_check fail 'usr check, no TPM udev rule: refused' release
usr_tree; sed -i '/tpmrm/s/GROUP="tss"/GROUP="root"/' "$usr/lib/udev/rules.d/60-tpm-udev.rules"
usr_check fail 'usr check, /dev/tpmrm0 of another group: refused' release
usr_tree; sed -i '/tpmrm/s/MODE="0660"/MODE="0600"/' "$usr/lib/udev/rules.d/60-tpm-udev.rules"
usr_check fail 'usr check, /dev/tpmrm0 mode 0600 (no group access): refused' release
usr_tree; sed -i '/^tss:/d' "$usr/lib/torngat/root/etc/group"
usr_check fail 'usr check, no group tss in the root'"'"'s template: refused' release
usr_tree; rm "$usr/lib/systemd/system/sysinit.target.wants/systemd-sysusers.service"
usr_check fail 'usr check, systemd-sysusers not wanted at boot: refused' release
usr_tree; rm -r "$sysusers_d"
usr_check fail 'usr check, systemd-sysusers with its condition on the time of /usr: refused' release
usr_tree; echo 'ConditionFirstBoot=yes' >>"$sysusers_d/10-torngat.conf"
usr_check fail 'usr check, systemd-sysusers under another condition: refused' release
usr_tree; printf '[Unit]\nConditionNeedsUpdate=/etc\n' >"$sysusers_d/20-more.conf"
usr_check fail 'usr check, systemd-sysusers with a second drop-in: refused' release
usr_tree; ln -s /dev/null "$usr/lib/torngat/root/etc/systemd/system/systemd-sysusers.service"
usr_check fail 'usr check, systemd-sysusers masked in the root'"'"'s template: refused' release
usr_tree; mkdir "$usr/lib/torngat/root/etc/systemd/system/systemd-sysusers.service.d"
printf '[Unit]\nConditionNeedsUpdate=/etc\n' >"$usr/lib/torngat/root/etc/systemd/system/systemd-sysusers.service.d/more.conf"
usr_check fail 'usr check, systemd-sysusers with a drop-in in the root'"'"'s template: refused' release
for m in iTCO_wdt sp5100_tco wdat_wdt i6300esb; do
  usr_tree; rm "$wdt/$m.ko.xz"
  usr_check fail "usr check, no $m driver in the initrd: refused" release
  usr_tree; : >"$wdt/$m.ko.xz"
  usr_check fail "usr check, an empty $m driver in the initrd: refused" release
done
usr_tree; mkdir -p "$usr/lib/torngat/root/etc/systemd/system"
for u in systemd-boot-update.service systemd-sysupdate.timer systemd-sysupdate-reboot.timer; do
  ln -s /dev/null "$usr/lib/torngat/root/etc/systemd/system/$u"
done
usr_check pass 'usr check, the units masked in the root'"'"'s template' release
for u in systemd-boot-update.service systemd-sysupdate.timer systemd-sysupdate-reboot.timer; do
  usr_tree; touch "$usr/lib/systemd/system/$u"
  usr_check fail "usr check, $u in /usr: refused" release
  usr_tree; mkdir "$usr/lib/systemd/system/timers.target.wants"; ln -s "../$u" "$usr/lib/systemd/system/timers.target.wants/$u"
  usr_check fail "usr check, a link named $u in /usr: refused" release
done
# AppArmor (#144 step 1, S1-9b): Debian's unit (it would load /etc/apparmor.d) a mask in /usr and in
# the root's template; the library (without it systemd ignores AppArmorProfile=) and the parser; the
# loader and the root device's unit, never skipped by a condition; no profile of the agent in the
# base (it comes with the extension).
for where in lib/systemd/system lib/torngat/root/etc/systemd/system; do
  usr_tree; rm "$usr/$where/apparmor.service"
  usr_check fail "usr check, no apparmor.service mask in /usr/$where: refused" release
  usr_tree; rm "$usr/$where/apparmor.service"; echo "[Service]" >"$usr/$where/apparmor.service"
  usr_check fail "usr check, apparmor.service in /usr/$where a unit, not a mask: refused" release
done
usr_tree; rm "$usr"/lib/x86_64-linux-gnu/libapparmor.so.1*
usr_check fail 'usr check, no libapparmor.so.1: refused' release
usr_tree; rm "$usr/lib/x86_64-linux-gnu/libapparmor.so.1.12.0"
usr_check fail 'usr check, libapparmor.so.1 a link to nothing: refused' release
usr_tree; rm "$usr/lib/x86_64-linux-gnu/libbpf.so.1.5.0"
usr_check fail 'usr check, no libbpf.so.1: refused' release
usr_tree; echo '+SELINUX -BPF_FRAMEWORK' >"$usr/lib/x86_64-linux-gnu/libsystemd-shared-257.so"
usr_check fail 'usr check, systemd without BPF: refused' release
usr_tree; rm "$usr/sbin/apparmor_parser"
usr_check fail 'usr check, no apparmor_parser: refused' release
for f in systemd/system/torngat-apparmor.service systemd/system/torngat-apparmor-root.service \
  torngat/apparmor-load torngat/apparmor-root torngat/apparmor-parser.conf; do
  usr_tree; rm "$usr/lib/$f"
  usr_check fail "usr check, no /usr/lib/$f: refused" release
done
usr_tree; sed -i 's/^\[Unit\]$/&\nConditionPathExists=\/usr\/lib\/torngat\/apparmor.d\/torngat-agent/' \
  "$usr/lib/systemd/system/torngat-apparmor.service"
usr_check fail 'usr check, a Condition line in the loader: refused' release
usr_tree; sed -i 's/^\[Unit\]$/&\n  AssertPathExists=\/run/' "$usr/lib/systemd/system/torngat-apparmor-root.service"
usr_check fail 'usr check, an Assert line in the root device'"'"'s unit: refused' release
usr_tree; mkdir "$usr/lib/torngat/apparmor.d"; echo 'profile torngat-agent {}' >"$usr/lib/torngat/apparmor.d/torngat-agent"
usr_check fail 'usr check, the agent'"'"'s profile in the base: refused' release
# The second step of S1-9b: the loader is wanted by multi-user.target on every node; neither unit
# has a drop-in but the dev switch's (in a --dev image only, exactly its two lines); the AppArmor
# test switch and the probe profile in a --dev image only.
wants=lib/systemd/system/multi-user.target.wants/torngat-apparmor.service
usr_tree; rm "$usr/$wants"
usr_check fail 'usr check, the loader not wanted by multi-user.target: refused' release
usr_tree; ln -sf ../torngat-boot-check.service "$usr/$wants"
usr_check fail 'usr check, the loader'"'"'s wants link to another unit: refused' release
usr_tree; dev_dropin
ok 'usr check, the AppArmor dev pieces found in build.sh' eval 'grep -qx "ExecStartPost=/usr/lib/torngat/apparmor-dev" "$usr/lib/systemd/system/torngat-apparmor.service.d/50-dev-test.conf" &&
  grep -qF torngat.test.apparmor=complain "$usr/lib/torngat/apparmor-dev" && grep -q "^profile torngat-agent-probe {" "$usr/lib/torngat/apparmor-dev.d/torngat-agent-probe"'
usr_tree; dev_dropin; rm "$usr/lib/torngat/apparmor-dev.d/torngat-agent-probe"
usr_check fail 'usr check, dev, no probe profile: refused' dev
usr_tree; dev_dropin; rm "$usr/lib/torngat/apparmor-dev"
usr_check fail 'usr check, dev, no AppArmor test switch: refused' dev
usr_tree; dev_dropin; rm -r "$usr/lib/systemd/system/torngat-apparmor.service.d"
usr_check fail 'usr check, dev, no drop-in of the loader: refused' dev
usr_tree; dev_dropin; echo '[Service]' >"$usr/lib/systemd/system/torngat-apparmor.service.d/60-other.conf"
usr_check fail 'usr check, dev, a second drop-in of the loader: refused' dev
usr_tree; dev_dropin; sed -i 's/^\[Service\]$/[Unit]\nConditionPathExists=\/x\n&/' "$usr/lib/systemd/system/torngat-apparmor.service.d/50-dev-test.conf"
usr_check fail 'usr check, dev, a Condition line in the loader'"'"'s drop-in: refused' dev
usr_tree; dev_dropin; echo 'ExecStart=/bin/true' >>"$usr/lib/systemd/system/torngat-apparmor.service.d/50-dev-test.conf"
usr_check fail 'usr check, dev, a third line in the loader'"'"'s drop-in: refused' dev
usr_tree; dev_dropin; mkdir "$usr/lib/systemd/system/torngat-apparmor-root.service.d"
usr_check fail 'usr check, dev, a drop-in of the root device'"'"'s unit: refused' dev
for where in lib/systemd/system lib/torngat/root/etc/systemd/system; do
  for u in torngat-apparmor.service torngat-apparmor-root.service; do
    usr_tree; mkdir -p "$usr/$where/$u.d"; echo '[Unit]' >"$usr/$where/$u.d/10-x.conf"
    usr_check fail "usr check, release, a drop-in of $u in /usr/$where: refused" release
  done
done
usr_tree; mkdir -p "$usr/lib/torngat/apparmor-dev.d"; echo 'profile torngat-agent-probe {}' >"$usr/lib/torngat/apparmor-dev.d/torngat-agent-probe"
usr_check fail 'usr check, release, the probe profile: refused' release
usr_tree; echo 'profile x {}' >"$usr/share/torngat-agent-probe"
usr_check fail 'usr check, release, a file named torngat-agent-probe anywhere: refused' release
usr_tree; printf 'binary\0data torngat.test.apparmor=complain\0' >"$usr/share/other"
usr_check fail 'usr check, release, the AppArmor test switch in a file: refused' release
usr_tree; dev_dropin
usr_check fail 'usr check, release, every dev piece: refused' release
rm -rf "$usr" "$initrd"

# check-cmdline.sh on made-up command lines, the first one shaped like the image's own.
base="usrhash=$(printf '0%.0s' {1..64}) root=/dev/mapper/root rootfstype=ext4 rw mount.usr=/dev/mapper/usr"
base+=" mount.usrfstype=erofs mount.usrflags=ro systemd.gpt_auto=no rd.fstab=no noresume"
base+=" systemd.import_credentials=no console=ttyS0 console=tty0 systemd.firstboot=no panic=30"
cmdline_check() { # WANT LABEL MODE CMDLINE
  local got=fail
  ! image/check-cmdline.sh "$3" test.efi <<<"$4" >/dev/null 2>&1 || got=pass
  report "$1" "$got" "$2"
}
cmdline_check pass 'command line, release, as built' release "$base"
cmdline_check pass 'command line, dev, as built' dev "$base"
cmdline_check fail 'command line, release, the boot check'"'"'s test switch: refused' release "$base torngat.test.boot-check=fail"
# The AppArmor test switch (#144 step 1, S1-9b): a test word like the others, refused in a release
# build by the generic rule (a guard: it passes before and after the change).
cmdline_check fail 'command line, release, the AppArmor test switch: refused' release "$base torngat.test.apparmor=complain"
cmdline_check pass 'command line, dev, the AppArmor test switch' dev "$base torngat.test.apparmor=complain"
cmdline_check fail 'command line, release, another torngat.test. option, first: refused' release "torngat.test.trial=x $base"
cmdline_check pass 'command line, dev, test switches' dev "$base torngat.test.trial=x torngat.test.boot-check=fail"
cmdline_check fail 'command line, release, the stage'"'"'s test stop switch: refused' release "$base torngat.test.stage-stop"
cmdline_check fail 'command line, release, torngat.test.stage_stop: refused' release "$base torngat.test.stage_stop"
cmdline_check pass 'command line, dev, the stage'"'"'s test stop switch' dev "$base torngat.test.stage-stop"
cmdline_check fail 'command line, no panic=30: refused' dev "${base/ panic=30/}"
cmdline_check fail 'command line, a second panic=: refused' dev "$base panic=0"
cmdline_check fail 'command line, a second root=: refused' release "$base root=/dev/sda2"
cmdline_check fail 'command line, no systemd.gpt_auto=no: refused' release "${base/ systemd.gpt_auto=no/}"
cmdline_check fail 'command line, no systemd.import_credentials=no: refused' release "${base/ systemd.import_credentials=no/}"
cmdline_check fail 'command line, no rd.fstab=no: refused' release "${base/ rd.fstab=no/}"
cmdline_check fail 'command line, fstab=no instead of rd.fstab=no: refused' release "${base/ rd.fstab=no/ fstab=no}"
# The last value wins: a later one, in any spelling, overrides the one required.
cmdline_check fail 'command line, words split by tabs and newlines: refused' release "${base// /$'\t'}"$'\n'
cmdline_check fail 'command line, a later systemd.gpt_auto=yes: refused' release "$base systemd.gpt_auto=yes"
cmdline_check fail 'command line, a later rd.systemd.gpt_auto=yes: refused' release "$base rd.systemd.gpt_auto=yes"
cmdline_check fail 'command line, a later systemd.gpt-auto=yes: refused' release "$base systemd.gpt-auto=yes"
cmdline_check fail 'command line, a later systemd.gpt_auto alone (yes): refused' release "$base systemd.gpt_auto"
cmdline_check fail 'command line, a later systemd.import_credentials=yes: refused' release "$base systemd.import_credentials=yes"
cmdline_check fail 'command line, a later rd.systemd.import_credentials=1: refused' release "$base rd.systemd.import_credentials=1"
cmdline_check fail 'command line, a later rd.fstab=yes: refused' release "$base rd.fstab=yes"
cmdline_check fail 'command line, a later fstab=yes: refused' release "$base fstab=yes"
cmdline_check fail 'command line, a second root= after a tab: refused' release "$base"$'\t'"root=/dev/sda2"
cmdline_check fail 'command line, a second panic= after a newline: refused' release "$base"$'\n'"panic=0"
cmdline_check fail 'command line, the same panic=30 twice: refused' release "$base panic=30"
cmdline_check fail 'command line, rd.root=: refused' release "$base rd.root=/dev/sda2"
cmdline_check fail 'command line, release, a torngat.test. option after a tab: refused' release "$base"$'\t'"torngat.test.trial=x"
cmdline_check fail 'command line, release, torngat.test.boot_check=fail: refused' release "$base torngat.test.boot_check=fail"
cmdline_check fail 'command line, release, rd.torngat.test.trial=x: refused' release "$base rd.torngat.test.trial=x"
cmdline_check fail 'command line, a quote: refused' release "$base \"panic=0 x\""
# systemd removes single quotes too (a word may start with one), and the kernel reads no option after --.
cmdline_check fail "command line, a single-quoted 'systemd.gpt_auto=yes: refused" release "$base 'systemd.gpt_auto=yes"
cmdline_check fail "command line, a single-quoted 'systemd.import_credentials=yes: refused" release "$base 'systemd.import_credentials=yes"
cmdline_check fail "command line, a single-quoted 'rd.fstab=yes: refused" release "$base 'rd.fstab=yes"
cmdline_check fail "command line, a single-quoted 'root=/dev/sda2': refused" release "$base 'root=/dev/sda2'"
cmdline_check fail "command line, a single-quoted 'panic=0': refused" release "$base 'panic=0'"
cmdline_check fail 'command line, a backslash inside a key (sys\temd.import_credentials=yes): refused' release "$base sys\\temd.import_credentials=yes"
cmdline_check fail 'command line, a backslash at the end: refused' release "$base x\\"
cmdline_check fail 'command line, the required words after --: refused' release "root=/dev/mapper/root -- ${base/root=\/dev\/mapper\/root /}"
cmdline_check fail 'command line, -- at the end: refused' dev "$base --"
cmdline_check pass 'command line, words with - and -- inside them, no bare --' release "$base x--y --z"
# Only printable ASCII words one space apart: systemd 257 does not split on \v or \f (and then ignores
# the value it cannot read), the kernel splits on 0xA0, bash on neither or both.
cmdline_check fail 'command line, systemd.gpt_auto=no\vx: refused' release "$base systemd.gpt_auto=no"$'\v'x
cmdline_check fail 'command line, rd.fstab=no\fx: refused' release "$base rd.fstab=no"$'\f'x
cmdline_check fail 'command line, systemd.import_credentials=no\vx: refused' release "$base systemd.import_credentials=no"$'\v'x
cmdline_check fail 'command line, x\xa0panic=0: refused' release "$base x"$'\xc2\xa0'panic=0
cmdline_check fail 'command line, x\xa0--\xa0 before the required words: refused' release \
  "x"$'\xc2\xa0'--$'\xc2\xa0'"${base/ panic=30/} panic=30"
cmdline_check fail 'command line, a carriage return: refused' release "$base"$'\r'
cmdline_check fail 'command line, a DEL byte: refused' release "$base x"$'\x7f'
cmdline_check fail 'command line, two spaces: refused' release "${base/ /  }"
cmdline_check fail 'command line, a space first: refused' release " $base"
cmdline_check fail 'command line, a space last: refused' release "$base "
# No sysctl option at all: sysctl.kernel.panic= has more spellings than are worth listing.
for w in sysctl.kernel.panic=0 sysctl.kernel/panic=0 sysctl/kernel.panic=0 sysctl.kernel..panic=0 \
  sysctl..kernel.panic=0 sysctl.kernel/./panic=0 sysctl.kernel/../kernel/panic=0 sysctl./proc/sys/kernel/panic=0; do
  cmdline_check fail "command line, $w: refused" release "$base $w"
done
cmdline_check fail 'command line, dev, sysctl.kernel/panic=0: refused' dev "$base sysctl.kernel/panic=0"
cmdline_check fail 'command line, any sysctl. option (sysctl.kernel.panic_on_oops=1): refused' release "$base sysctl.kernel.panic_on_oops=1"
# check-lockdown.sh: the kernel's lockdown, confidentiality, once (#144 step 1).
lockdown_check() { # WANT LABEL CMDLINE (as the section has it: a NUL at the end)
  local got=fail
  ! printf '%s\0' "$3" | image/check-lockdown.sh test.efi >/dev/null 2>&1 || got=pass
  report "$1" "$got" "$2"
}
lockdown_check pass 'lockdown, confidentiality' "$base lockdown=confidentiality"
lockdown_check pass 'lockdown, confidentiality, first' "lockdown=confidentiality $base"
# The development images' AppArmor switch is not an AppArmor option of the kernel's (its name starts
# with torngat.): a later widening of the LSM rule must not end it silently (a guard).
lockdown_check pass 'lockdown, torngat.test.apparmor=complain passes' "$base lockdown=confidentiality torngat.test.apparmor=complain"
lockdown_check pass 'lockdown, the command line of mkosi.conf' \
  "$(sed -n 's/^KernelCommandLine=//p' image/mkosi.conf)"
lockdown_check fail 'lockdown, none: refused' "$base"
lockdown_check fail 'lockdown, integrity: refused' "$base lockdown=integrity"
lockdown_check fail 'lockdown, none as its value: refused' "$base lockdown=none"
lockdown_check fail 'lockdown, rd.lockdown= only: refused' "$base rd.lockdown=confidentiality"
lockdown_check fail 'lockdown, twice: refused' "$base lockdown=confidentiality lockdown=integrity"
lockdown_check fail 'lockdown, a word alone: refused' "$base lockdown=confidentiality lockdown"
lockdown_check fail 'lockdown, a part of another word only: refused' "$base xlockdown=confidentiality"
# The LSM words: the signed line cannot turn AppArmor off or change the LSM order (S1-9a).
lockdown_check pass 'lockdown, words that only contain an LSM word pass' "$base lockdown=confidentiality myapparmor=0 xsecurity=selinux lsm_x=1 xapparmor.enabled=0 mybootconfig=1 initcall_blacklist=sysfb_init initcall_blacklist=foo,bar initcall-blacklist=foo initcall_blacklist= initcall_blacklist=,, initcall_blacklist=init_profile_hash initcall_blacklist=securityfs_init2 initcall_blacklist=foo,securityfs_init2"
# (apparmor. options are the module's parameters, read from the boot line: - and _ are the same in them.)
for w in apparmor=0 apparmor=1 apparmor security=selinux security=apparmor security lsm=landlock \
  lsm=lockdown,yama lsm apparmor.enabled=0 apparmor.enabled=N apparmor.enabled=off apparmor.mode=complain \
  apparmor.lock-policy=1 apparmor.lock_policy=1 bootconfig bootconfig=1 \
  initcall_blacklist=aa_create_aafs initcall_blacklist=foo,apparmor_nf_ip_init initcall-blacklist=aa_create_aafs \
  initcall_blacklist=apparmor_init,foo initcall_blacklist=securityfs_init initcall_blacklist=foo,securityfs_init \
  initcall_blacklist=foo,,aa_x bootconfig=; do
  lockdown_check fail "lockdown, $w: refused" "$base lockdown=confidentiality $w"
done
lockdown_check fail 'lockdown, first word apparmor=0: refused' "apparmor=0 $base lockdown=confidentiality"
# The section as build.sh passes it: a NUL only as its last byte (as the UKI has it).
cmdline_nul() { # WANT LABEL PRINTF-FORMAT (%s is $base)
  local got=fail
  # shellcheck disable=SC2059
  ! printf "$3" "$base" | image/check-cmdline.sh release test.efi >/dev/null 2>&1 || got=pass
  report "$1" "$got" "$2"
}
cmdline_nul pass 'command line, one NUL at the end (as built)' '%s\0'
cmdline_nul fail 'command line, a NUL then panic=0: refused' '%s\0panic=0'
cmdline_nul fail 'command line, the required words after a NUL: refused' 'quiet\0%s'
cmdline_nul fail 'command line, two NULs at the end: refused' '%s\0\0'
cmdline_nul fail 'command line, only a NUL: refused' '\0'
cmdline_nul pass 'command line, a newline then a NUL at the end' '%s\n\0'
cmdline_nul fail 'command line, a NUL then a newline at the end: refused' '%s\0\n'
cmdline_nul fail 'command line, two newlines at the end: refused' '%s\n\n'

# extract-initrd.py on made-up UKI initrds: two zstd-compressed cpio archives (the second in two
# frames), with or without zeros between them, as ukify joins them. Needs zstd and cpio.
x=$tmp/initrd-x
mkdir -p "$x/a/usr/lib/systemd/system.conf.d" "$x/b/usr/lib/modules/6.12/kernel/drivers/watchdog"
echo RuntimeWatchdogSec=1min >"$x/a/usr/lib/systemd/system.conf.d/80-torngat.conf"
head -c 100000 /dev/urandom >"$x/b/usr/lib/modules/6.12/kernel/drivers/watchdog/iTCO_wdt.ko.xz"
echo other >"$x/b/usr/lib/other"
for a in a b; do (cd "$x/$a" && find usr | cpio -o -H newc --quiet >"$x/$a.cpio"); done
zstd -q "$x/a.cpio" -o "$x/a.zst"
head -c 50000 "$x/b.cpio" | zstd -q >"$x/b.zst"
tail -c +50001 "$x/b.cpio" | zstd -q >>"$x/b.zst"
extract() { # WANT LABEL INITRD
  local got=fail
  rm -rf "$x/out"
  if image/extract-initrd.py "$3" "$x/out" "$x/all.zst" 'usr/lib/systemd/system.conf.d/*' \
    'usr/lib/modules/*/kernel/drivers/watchdog/*' >/dev/null 2>&1 &&
    cmp -s "$x/out/usr/lib/systemd/system.conf.d/80-torngat.conf" "$x/a/usr/lib/systemd/system.conf.d/80-torngat.conf" &&
    cmp -s "$x/out/usr/lib/modules/6.12/kernel/drivers/watchdog/iTCO_wdt.ko.xz" \
      "$x/b/usr/lib/modules/6.12/kernel/drivers/watchdog/iTCO_wdt.ko.xz" &&
    [ ! -e "$x/out/usr/lib/other" ]; then got=pass; fi
  report "$1" "$got" "$2"
}
cat "$x/a.zst" "$x/b.zst" >"$x/joined"
extract pass 'initrd extract, archives joined without padding' "$x/joined"
{ cat "$x/a.zst"; head -c $(((4 - $(stat -c %s "$x/a.zst") % 4) % 4 + 4)) /dev/zero; cat "$x/b.zst"; head -c 3 /dev/zero; } >"$x/padded"
extract pass 'initrd extract, archives padded with zeros' "$x/padded"
{ cat "$x/a.zst"; echo junk; cat "$x/b.zst"; } >"$x/junk"
extract fail 'initrd extract, something else between the archives: refused' "$x/junk"
head -c -10 "$x/joined" >"$x/short"
extract fail 'initrd extract, cut short: refused' "$x/short"
# Refusals: a non-zero exit with the message, never a Python traceback. newc writes a "newc"
# archive of NAME:KIND:NLINK:TEXT entries (KIND f, d or l), then TRAILER!!! unless the first argument
# is -n, compressed by zstd.
newc() {
  python3 -I -c '
import sys
out = bytearray()
def entry(name, mode, nlink, data):
    global out
    n = name.encode() + b"\0"
    out += b"070701" + b"".join(b"%08X" % v for v in (0, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(n), 0))
    out += n + b"\0" * (-(110 + len(n)) % 4) + data + b"\0" * (-len(data) % 4)
args = sys.argv[1:]
trailer = args[:1] != ["-n"]
for a in args[1 - trailer:]:
    name, kind, nlink, text = a.split(":", 3)
    entry(name, {"f": 0o100644, "d": 0o40755, "l": 0o120777}[kind], int(nlink), text.encode())
if trailer:
    entry("TRAILER!!!", 0, 1, b"")
sys.stdout.buffer.write(out)' "$@" | zstd -q -c
}
extract_refused() { # LABEL MESSAGE INITRD
  local err got=fail
  rm -rf "$x/out"
  err=$(image/extract-initrd.py "$3" "$x/out" "$x/all.zst" 'usr/lib/systemd/system.conf.d/*' 2>&1) && got=pass
  [ "$got" = pass ] || [[ $err == *"$2"* && $err != *Traceback* ]] || got="fail with: $err"
  report fail "$got" "$1"
}
conf=usr/lib/systemd/system.conf.d/80-torngat.conf
newc usr:d:1: "$conf:f:1:RuntimeWatchdogSec=1min" >"$x/plain"
rm -rf "$x/out"
got=fail
image/extract-initrd.py "$x/plain" "$x/out" "$x/all.zst" 'usr/lib/systemd/system.conf.d/*' >/dev/null 2>&1 &&
  [ "$(cat "$x/out/$conf")" = RuntimeWatchdogSec=1min ] && got=pass
report pass "$got" 'initrd extract, a made-up archive as newc writes it (control)'
newc ./usr:d:1: "./$conf:f:1:x" >"$x/dot"
extract_refused 'initrd extract, a name starting with ./: refused' 'unexpected path' "$x/dot"
newc "/$conf:f:1:x" >"$x/abs"
extract_refused 'initrd extract, an absolute name: refused' 'unexpected path' "$x/abs"
newc "usr/lib//systemd/x:f:1:x" "$conf:f:1:x" >"$x/slashes"
extract_refused 'initrd extract, a name with //, not extracted: refused' 'unexpected path' "$x/slashes"
newc "usr/lib/../lib/x:d:1:" "$conf:f:1:x" >"$x/dotdot"
extract_refused 'initrd extract, a name with .., a directory: refused' 'unexpected path' "$x/dotdot"
newc ":d:1:" "$conf:f:1:x" >"$x/noname"
extract_refused 'initrd extract, an empty name: refused' 'unexpected path' "$x/noname"
newc "$conf:f:1:RuntimeWatchdogSec=1min" "$conf:f:1:RuntimeWatchdogSec=0" >"$x/twice"
extract_refused 'initrd extract, a file twice in one archive: refused' 'twice' "$x/twice"
{ newc "$conf:f:1:RuntimeWatchdogSec=1min"; newc "$conf:f:1:RuntimeWatchdogSec=0"; } >"$x/twice2"
extract_refused 'initrd extract, a file again in the next archive: refused' 'twice' "$x/twice2"
# The kernel replaces a file with a later entry of any type.
{ newc "$conf:f:1:RuntimeWatchdogSec=1min"; newc "$conf:l:1:/dev/null"; } >"$x/linkover"
extract_refused 'initrd extract, a link over the file in the next archive: refused' 'twice' "$x/linkover"
newc "$conf:f:1:RuntimeWatchdogSec=1min" "$conf:d:1:" >"$x/dirover"
extract_refused 'initrd extract, a directory over the file: refused' 'twice' "$x/dirover"
newc "$conf:l:1:/dev/null" "$conf:f:1:RuntimeWatchdogSec=1min" >"$x/linkfirst"
extract_refused 'initrd extract, a link then the file: refused' 'twice' "$x/linkfirst"
# edit OFFSET BYTE: newc's output with that byte (decimal) of the archive changed.
edit() {
  zstd -dcq | python3 -I -c '
import sys
d = bytearray(sys.stdin.buffer.read())
d[int(sys.argv[1])] = int(sys.argv[2])
sys.stdout.buffer.write(d)' "$@" | zstd -q -c
}
# The kernel reads the header's fields as hexadecimal digits only; int() also takes a space, +, 0x, _.
# The file size's field starts at byte 54, with 00.
for c in '54 32 a space' '54 43 +' '55 120 0x' '55 95 _'; do
  read -r at byte what <<<"$c"
  newc "$conf:f:1:RuntimeWatchdogSec=1min" | edit "$at" "$byte" >"$x/hex"
  extract_refused "initrd extract, a header field with $what: refused" 'malformed cpio' "$x/hex"
done
newc "$conf:f:1:RuntimeWatchdogSec=1min" | edit $((110 + 3)) 0 >"$x/nulname"
extract_refused 'initrd extract, a NUL inside a name: refused' 'NUL' "$x/nulname"
newc "$conf:f:1:RuntimeWatchdogSec=1min" | edit $((110 + ${#conf})) 120 >"$x/nonul"
extract_refused 'initrd extract, a name without its final NUL: refused' 'NUL' "$x/nonul"
newc "$conf:f:1:RuntimeWatchdogSec=1min" | edit 100 48 | edit 101 48 >"$x/nameless" # name size 0
extract_refused 'initrd extract, a name of size 0: refused' 'NUL' "$x/nameless"
newc "$conf:f:2:" "usr/lib/other:f:2:RuntimeWatchdogSec=1min" >"$x/hardlink"
extract_refused 'initrd extract, a hard link (no data in its entry): refused' 'hard link' "$x/hardlink"
newc -n "$conf:f:1:RuntimeWatchdogSec=1min" >"$x/notrailer"
extract_refused 'initrd extract, no TRAILER!!!: refused' 'no TRAILER' "$x/notrailer"
{ newc "$conf:f:1:RuntimeWatchdogSec=1min"; newc -n usr/lib/other:f:1:x; } >"$x/notrailer2"
extract_refused 'initrd extract, the second archive without TRAILER!!!: refused' 'no TRAILER' "$x/notrailer2"
: >"$x/empty"
extract_refused 'initrd extract, an empty file: refused' 'no zstd frame' "$x/empty"
printf '\x28\xb5\x2f\xfd' >"$x/magic"
extract_refused 'initrd extract, only the zstd magic: refused' 'cut short' "$x/magic"
printf '\x28\xb5\x2f\xfd\x00\x00\x15\x00\x00\xff\xff' >"$x/badframe" # one compressed block of garbage
extract_refused 'initrd extract, a frame zstd cannot decompress: refused' 'cannot decompress' "$x/badframe"
printf '070701zz' | zstd -q -c >"$x/badheader"
extract_refused 'initrd extract, a cpio header cut short: refused' 'cpio' "$x/badheader"
# ALL, every archive as one, as build.sh passes it to tools/check-initrd (which reads one archive):
# the first archive has the masks (mkosi's), a later one may not unmask a unit or bring the programs.
masks=()
for u in systemd-sysext.service systemd-sysext@.service systemd-sysext.socket systemd-sysext-initrd.service \
  systemd-confext.service systemd-confext-initrd.service; do
  masks+=("usr/lib/systemd/system/$u:l:1:/dev/null")
done
all_check() { # WANT LABEL MESSAGE ENTRY... (of the second archive)
  local want=$1 label=$2 msg=$3 err got=fail
  shift 3
  { newc "${masks[@]}" "$conf:f:1:RuntimeWatchdogSec=1min"; newc "$@"; } >"$x/two"
  rm -rf "$x/out"
  err=$(image/extract-initrd.py "$x/two" "$x/out" "$x/all.zst" 'usr/lib/systemd/system.conf.d/*' 2>&1 &&
    image/tools/check-initrd "$x/all.zst" 2>&1) && got=pass
  [ "$got" = pass ] || [[ $err == *"$msg"* ]] || got="fail with: $err"
  report "$want" "$got" "$label"
}
all_check pass 'initrd extract, every archive for check-initrd, nothing in the second' '' usr/lib/other:f:1:x
image/tools/check-initrd "$x/two" >/dev/null 2>&1 && got=pass || got=fail
report pass "$got" 'initrd extract, the first archive passes check-initrd alone (control)'
all_check fail 'initrd extract, systemd-sysext in the second archive: refused' 'programs that can merge' \
  usr/lib/other:f:1:x usr/bin/systemd-sysext:f:1:x
all_check fail 'initrd extract, systemd-confext (a link) in the second archive: refused' 'programs that can merge' \
  usr/sbin/systemd-confext:l:1:systemd-sysext
all_check fail 'initrd extract, a mask replaced in the second archive: refused' 'units that can merge' \
  "usr/lib/systemd/system/systemd-sysext-initrd.service:f:1:[Unit]"
all_check fail 'initrd extract, a new confext unit in the second archive: refused' 'units that can merge' \
  "usr/lib/systemd/system/systemd-confext-x.service:f:1:[Unit]"
# The kernel follows a link to a directory when it makes an entry under it: check-initrd would read
# another path. Refused in either order, in any archive.
all_check pass 'initrd extract, links with nothing under them (control)' '' \
  bin:l:1:usr/bin usr/lib/z:l:1:/dev/null usr/lib/other:f:1:x
all_check fail 'initrd extract, a unit under a link to /etc/systemd: refused' 'under a link' \
  usr/x:l:1:/etc/systemd usr/x/system:d:1: "usr/x/system/systemd-sysext.service:f:1:[Service]"
all_check fail 'initrd extract, systemd-sysext under a link to /usr/bin: refused' 'under a link' \
  usr/y:l:1:/usr/bin usr/y/systemd-sysext:f:1:x
all_check fail 'initrd extract, a unit, then a link over its directory: refused' 'under a link' \
  "usr/x/system/systemd-sysext.service:f:1:[Service]" usr/x:l:1:/etc/systemd
all_check fail 'initrd extract, systemd-sysext, then a link over its directory: refused' 'under a link' \
  usr/y/systemd-sysext:f:1:x usr/y:l:1:/usr/bin
all_check fail 'initrd extract, a link over the first archive'"'"'s usr/lib/systemd: refused' 'under a link' \
  usr/lib/systemd:l:1:/etc/systemd
{ newc "${masks[@]}"; { printf '\0'; newc usr/lib/other:f:1:x | zstd -dcq; } | zstd -q -c; } >"$x/unaligned"
extract_refused 'initrd extract, an archive not on a 4-byte boundary: refused' '4-byte boundary' "$x/unaligned"
rm -rf "$x"

# loader-var and trial-boot on made-up EFI variables (4 bytes of attributes, then UTF-16), in a
# directory of their own instead of /sys/firmware/efi/efivars.
efivars=$tmp/efivars
mkdir "$efivars"
sed "s|^var=/sys/firmware/efi/efivars/|var=$efivars/|" image/mkosi.extra/usr/lib/torngat/loader-var >"$tmp/loader-var"
grep -q "^var=$efivars/" "$tmp/loader-var" || { echo "FAIL: loader-var's var= line not replaced" >&2; exit 1; }
sed "s|/usr/lib/torngat/loader-var|bash $tmp/loader-var|" image/mkosi.extra/usr/lib/torngat/trial-boot >"$tmp/trial-boot"
efivar() { # NAME ATTRIBUTES VALUE (no VALUE: none)
  local f=$efivars/$1-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f
  rm -f "$f"
  [ $# = 2 ] || { printf "$2"; printf '%s' "$3" | sed 's/./&\x00/g'; printf '\0\0'; } >"$f"
}
marker() { # WANT LABEL ATTRIBUTES PATH (no PATH: no variable)
  local got=normal
  efivar LoaderBootCountPath "${@:3}"
  ! bash "$tmp/trial-boot" || got=trial
  report "$1" "$got" "$2"
}
loader_var() { # WANT(value|refused) LABEL ATTRIBUTES VALUE
  local got
  efivar LoaderDevicePartUUID "$3" "$4"
  got=$(bash "$tmp/loader-var" LoaderDevicePartUUID) || got=refused
  [ "$got" = refused ] || [ "$got" != "$4" ] || got=value
  report "$1" "$got" "$2"
}
loader_var value 'loader-var, a volatile partition UUID: read' '\x06\0\0\0' 'a999621d-2ba0-4853-aad5-8123c0bd01be'
loader_var refused 'loader-var, a non-volatile one: refused' '\x07\0\0\0' 'a999621d-2ba0-4853-aad5-8123c0bd01be'
printf '\x06\0\0\0\xe9\0\0\0' >"$efivars/LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
got=refused; ! bash "$tmp/loader-var" LoaderDevicePartUUID >/dev/null || got=value
report refused "$got" 'loader-var, a value that is not ASCII: refused'
marker trial 'trial-boot marker, +1 booted (now +0-1): trial' '\x06\0\0\0' '\EFI\Linux\torngat_2026.1.1+0-1.efi'
marker trial 'trial-boot marker, tries left (+2-1): trial' '\x06\0\0\0' '\EFI\Linux\torngat_2026.1.1+2-1.efi'
marker trial 'trial-boot marker, a name with + in it (mkosi'"'"'s): trial' '\x06\0\0\0' '\EFI\Linux\torngat-6.12+deb13-amd64+0-1.efi'
marker trial 'trial-boot marker, a try left after this boot (+1-2): trial' '\x06\0\0\0' '\EFI\Linux\torngat_2026.1.1+1-2.efi'
marker normal 'trial-boot marker, booted again with no try left (+0-3): normal' '\x06\0\0\0' '\EFI\Linux\torngat_2026.1.1+0-3.efi'
marker normal 'trial-boot marker, no try left before this boot (+0-2; also the last of two tries: updates use one): normal' '\x06\0\0\0' '\EFI\Linux\torngat_2026.1.1+0-2.efi'
marker normal 'trial-boot marker, non-volatile variable: normal' '\x07\0\0\0' '\EFI\Linux\torngat_2026.1.1+0-1.efi'
marker normal 'trial-boot marker, no counter in the name: normal' '\x06\0\0\0' '\EFI\Linux\torngat_2026.1.1.efi'
marker normal 'trial-boot marker, not under \EFI\Linux: normal' '\x06\0\0\0' '\loader\entries\torngat+0-1.conf'
marker normal 'trial-boot marker, a path with ..: normal' '\x06\0\0\0' '\EFI\Linux\..\x+0-1.efi'
marker normal 'trial-boot marker, no variable: normal' '\x06\0\0\0'

# Exit codes, in both modes. By default (every caller but torngatd) they are as they always were:
# 0 or 1, also when nothing can be read. With TORNGAT_EFI_STRICT=1 (torngatd's host status), 2 means
# "cannot tell": systemd-boot's LoaderInfo is missing, or the variable cannot be read. The cases
# above ran without LoaderInfo, in the default mode.
exit_code() { # WANT LABEL COMMAND...
  local got=0
  "${@:3}" >/dev/null 2>&1 || got=$?
  report "$1" "$got" "$2"
}
strict() { TORNGAT_EFI_STRICT=1 "$@"; }
# An `od` that fails: a read error as the scripts see it, whoever runs this (root reads any file).
mkdir "$tmp/od-fails"
printf '#!/bin/sh\nexit 1\n' >"$tmp/od-fails/od"
chmod 755 "$tmp/od-fails/od"
od_fails() { PATH="$tmp/od-fails:$PATH" "$@"; }
counted='\EFI\Linux\torngat_2026.1.1+0-1.efi'
for mode in default strict; do
  run=env
  [ $mode = default ] || run=strict
  for info in without with; do
    if [ $info = with ]; then efivar LoaderInfo '\x06\0\0\0' 'systemd-boot 257'; else efivar LoaderInfo '\x06\0\0\0'; fi
    # Without LoaderInfo, strict mode cannot tell; the default mode reads what is there.
    want0=0 want1=1
    [ "$mode-$info" != strict-without ] || want0=2 want1=2
    efivar LoaderBootCountPath '\x06\0\0\0' "$counted"
    exit_code $want0 "trial-boot exit code, $mode, $info LoaderInfo, a trial: $want0" $run bash "$tmp/trial-boot"
    exit_code $want0 "loader-var exit code, $mode, $info LoaderInfo, set: $want0" $run bash "$tmp/loader-var" LoaderBootCountPath
    efivar LoaderBootCountPath '\x06\0\0\0' '\EFI\Linux\torngat_2026.1.1.efi'
    exit_code $want1 "trial-boot exit code, $mode, $info LoaderInfo, not a trial: $want1" $run bash "$tmp/trial-boot"
    efivar LoaderBootCountPath '\x07\0\0\0' "$counted"
    exit_code $want1 "loader-var exit code, $mode, $info LoaderInfo, persistent: $want1" $run bash "$tmp/loader-var" LoaderBootCountPath
    efivar LoaderBootCountPath '\x06\0\0\0'
    exit_code $want1 "loader-var exit code, $mode, $info LoaderInfo, not set: $want1" $run bash "$tmp/loader-var" LoaderBootCountPath
    exit_code $want1 "trial-boot exit code, $mode, $info LoaderInfo, no variable: $want1" $run bash "$tmp/trial-boot"
  done
  # LoaderInfo is there; the variable cannot be read.
  [ $mode = default ] && want=1 || want=2
  efivar LoaderBootCountPath '\x06\0\0\0' "$counted"
  exit_code $want "loader-var exit code, $mode, a read error: $want" od_fails $run bash "$tmp/loader-var" LoaderBootCountPath
  exit_code $want "trial-boot exit code, $mode, a read error: $want" od_fails $run bash "$tmp/trial-boot"
  if [ "$(id -u)" != 0 ]; then
    chmod 000 "$efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
    exit_code $want "loader-var exit code, $mode, a variable without read permission: $want" $run bash "$tmp/loader-var" LoaderBootCountPath
    exit_code $want "trial-boot exit code, $mode, a variable without read permission: $want" $run bash "$tmp/trial-boot"
    chmod 644 "$efivars/LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
  else
    printf 'skip  %s\n' "loader-var and trial-boot exit codes, $mode, a variable without read permission: run as root, which reads it anyway (the read error cases above cover it)"
  fi
done
# The machine started without systemd-boot (the firmware runs the image's stub, which sets
# LoaderDevicePartUUID): the boot partition is still found, by every caller but torngatd.
efivar LoaderInfo '\x06\0\0\0'
loader_var value 'loader-var, no LoaderInfo (no systemd-boot), default mode: read' '\x06\0\0\0' 'a999621d-2ba0-4853-aad5-8123c0bd01be'
efivar LoaderBootCountPath '\x06\0\0\0'

# stray SCRIPT TREE: the absolute paths SCRIPT names outside TREE (comments left out): none, once
# every path it looks at is moved under the test tree.
stray() {
  grep -vE '^[[:space:]]*#' "$1" | grep -oE '(^|[ "(<=])/(run|var|usr|etc|proc|sys)/[^ ")]*' | grep -vF "$2" || true
}

# torngat-install-extension (#144 step 1, S1-9b, owner's decision Q142 a): after each merge it makes,
# the merged extension's AppArmor profiles are loaded, and a load that fails at the install puts the
# previous extension back. Run with its paths moved under a tree of its own and stand-ins for
# systemctl, flock and check-extensions: no root, no real extension. An extension here is a text
# file: its version, its profiles (good: they load, bad: they do not) and whether it merges. The
# systemctl stand-in merges the file in place (its release file and profile file appear under the
# tree) and logs each merge, load and restart.
inst=$tmp/inst
mkdir -p "$inst/bin" "$inst/usr/lib/torngat"
sed -e "s|/var/lib/extensions|$inst/var/lib/extensions|g" \
  -e "s|/usr/lib/extension-release.d|$inst/usr/lib/extension-release.d|g" \
  -e "s|/usr/lib/torngat/|$inst/usr/lib/torngat/|g" \
  image/mkosi.extra/usr/sbin/torngat-install-extension >"$tmp/install-extension"
report "" "$(stray "$tmp/install-extension" "$inst")" 'installer, every path it looks at is moved under the test tree'
cat >"$inst/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
x=$INST/usr/lib/extension-release.d/extension-release.torngat-platform p=$INST/usr/lib/torngat/apparmor.d
# Unit names with or without .service: the script's own calls have it, the commands it prints for
# the operator do not.
case "${*%.service}" in
  "reset-failed systemd-sysext") ;;
  "restart systemd-sysext")
    rm -rf "$x" "$p"
    f=$INST/var/lib/extensions/torngat-platform.raw
    if [ -f "$f" ] && ! grep -qx merges=no "$f"; then
      v=$(sed -n 's/^version=//p' "$f")
      echo "SYSEXT_VERSION_ID=$v" >"$x"
      mkdir "$p"
      # PROFILES none: no profile file; empty: an empty one; link: a link to nothing (S1-9b).
      case $(sed -n 's/^profiles=//p' "$f") in
        none) ;;
        empty) : >"$p/torngat-agent" ;;
        link) ln -s nowhere "$p/torngat-agent" ;;
        *) sed -n "s/^profiles=/$v /p" "$f" >"$p/torngat-agent" ;;
      esac
      echo "merge $v" >>"$INST/calls"
    else
      echo "merge nothing" >>"$INST/calls"
    fi ;;
  "reload-or-restart torngat-apparmor")
    echo "load $(cat "$p/torngat-agent" 2>&1)" >>"$INST/calls"
    [[ $(cat "$p/torngat-agent") == *' good' ]] ;;
  # Q227 b: the agent masked for maintenance when $INST/var/masked exists (as systemctl says it).
  "show -P LoadState torngatd") if [ -e "$INST/var/masked" ]; then echo masked; else echo loaded; fi ;;
  "restart torngatd") if [ -e "$INST/var/masked" ]; then
      echo "Failed to restart torngatd.service: Unit torngatd.service is masked." >&2
      echo "restart refused: masked" >>"$INST/calls"
      exit 1
    fi
    echo "restart torngatd" >>"$INST/calls" ;;
  # Q221 a: the agent always restarted (logged as "restart"), the controller program if it runs; a
  # try-restart of the agent is logged as such, and fails the cases below.
  "try-restart torngat-controller") echo "restart ${2%.service}" >>"$INST/calls" ;;
  "try-restart torngatd") echo "try-restart torngatd" >>"$INST/calls" ;;
  *) echo "unexpected: systemctl $*" >>"$INST/calls"; exit 2 ;;
esac
EOF
printf '#!/bin/sh\nexit 0\n' >"$inst/bin/flock"
printf '#!/bin/sh\n[ "$1" = --update ] && sed -n "s/^version=//p" "$2"\n' >"$inst/usr/lib/torngat/check-extensions"
chmod +x "$inst/bin/systemctl" "$inst/bin/flock" "$inst/usr/lib/torngat/check-extensions"
ext() { # FILE VERSION PROFILES [merges=no]
  printf 'version=%s\nprofiles=%s\n%s\n' "$2" "$3" "${4:-}" >"$1"
}
in_place() { ext "$inst/var/lib/extensions/torngat-platform.raw" "$@"; }
left_as_prev() { ext "$inst/var/lib/extensions/torngat-platform.prev" "$@"; }
# The start of the printed load (Q179 a, Q227 b): the profiles, then the agent unless it is masked.
printed_load='  systemctl reload-or-restart torngat-apparmor && if [ "$(systemctl show -P LoadState torngatd)" = masked ]; then '
# installer WANT-EXIT WANT-CALLS LABEL SETUP...: SETUP (in a fresh tree) writes $inst/new and what is
# in place, then the install of $inst/new; its exit status and the stand-in's log, one line a step.
installer() {
  local want=$1 calls=$2 label=$3 rc=0
  shift 3
  rm -rf "$inst/var" "$inst/usr/lib/extension-release.d" "$inst/usr/lib/torngat/apparmor.d" "$inst/calls"
  mkdir -p "$inst/var/lib/extensions" "$inst/usr/lib/extension-release.d"
  touch "$inst/calls"
  "$@"
  INST=$inst PATH=$inst/bin:$PATH sh "$tmp/install-extension" "$inst/new" >/dev/null 2>"$inst/err" || rc=$?
  report "exit $want: $calls" "exit $rc: $(paste -sd, "$inst/calls")" "$label"
}
installer 1 'merge 2026.2.0,load 2026.2.0 bad,merge 2026.1.0,load 2026.1.0 good,restart torngatd,restart torngat-controller' \
  'installer, the new profiles do not load: the previous extension put back, merged, its profiles loaded, exit 1' \
  eval 'in_place 2026.1.0 good; ext "$inst/new" 2026.2.0 bad'
ok 'installer, the new profiles do not load: the previous file in place, no .prev left' \
  eval 'grep -qx version=2026.1.0 "$inst/var/lib/extensions/torngat-platform.raw" && [ ! -e "$inst/var/lib/extensions/torngat-platform.prev" ]'
ok 'installer, the new profiles do not load: said so' grep -q 'its AppArmor profiles do not load' "$inst/err"
installer 0 'merge 2026.2.0,load 2026.2.0 good,restart torngatd,restart torngat-controller' \
  'installer, the new profiles load: then the agent is restarted' \
  eval 'in_place 2026.1.0 good; ext "$inst/new" 2026.2.0 good'
installer 1 'merge nothing,merge nothing,restart torngatd,restart torngat-controller' \
  'installer, nothing merged after the rollback: no load asked' \
  ext "$inst/new" 2026.2.0 good merges=no
installer 0 'merge 2026.1.0,load 2026.1.0 good,merge 2026.2.0,load 2026.2.0 good,restart torngatd,restart torngat-controller' \
  'installer, an install cut short with no file in place: .prev put back, merged, its profiles loaded' \
  eval 'left_as_prev 2026.1.0 good; ext "$inst/new" 2026.2.0 good'
installer 1 'merge 2026.2.0,load 2026.2.0 bad,merge 2026.1.0,load 2026.1.0 bad,restart torngatd,restart torngat-controller' \
  'installer, the previous profiles do not load again either: stops' \
  eval 'in_place 2026.1.0 bad; ext "$inst/new" 2026.2.0 bad'
ok 'installer, the previous profiles do not load again either: the command to finish by hand' \
  grep -qF -- "$printed_load" "$inst/err"
ok 'installer, a stop on the profiles does not say the node may run without its extension' \
  eval '! grep -q "may run without its platform extension" "$inst/err"'
# The recovery of a run cut short: .prev put back and merged, its profiles do not load: it stops
# there, before the install, with the command to finish by hand.
installer 1 'merge 2026.1.0,load 2026.1.0 bad,restart torngatd,restart torngat-controller' \
  'installer, an install cut short, .prev put back whose profiles do not load: stops before the install' \
  eval 'left_as_prev 2026.1.0 bad; ext "$inst/new" 2026.2.0 good'
ok 'installer, an install cut short, .prev put back whose profiles do not load: the command to finish by hand' \
  eval 'grep -q "loading the AppArmor profiles of .* again failed" "$inst/err" && grep -qF -- "$printed_load" "$inst/err"'
# No previous extension: the new one's profiles do not load, it is removed, nothing is merged and
# no load is asked for nothing.
installer 1 'merge 2026.2.0,load 2026.2.0 bad,merge nothing,restart torngatd,restart torngat-controller' \
  'installer, the new profiles do not load and there was no previous extension: removed, exit 1' \
  ext "$inst/new" 2026.2.0 bad
ok 'installer, the new profiles do not load and there was no previous extension: nothing in place, no .prev' \
  eval '[ -z "$(ls -A "$inst/var/lib/extensions" | grep -vx .torngat-install-extension.lock)" ]'
# An extension without the agent's profiles is not installed on this base (#144 step 1, S1-9b, owner's
# decision Q168 a): no profile file, an empty one, a link to nothing. No load is asked for it; the
# previous extension is put back, merged and its profiles loaded.
for kind in none empty link; do
  installer 1 'merge 2026.2.0,merge 2026.1.0,load 2026.1.0 good,restart torngatd,restart torngat-controller' \
    "installer, an extension without profiles ($kind) is not installed: the previous one put back and loaded, exit 1" \
    eval "in_place 2026.1.0 good; ext \"\$inst/new\" 2026.2.0 $kind"
  ok "installer, an extension without profiles ($kind): said so" grep -q 'or it has none' "$inst/err"
done
installer 1 'merge 2026.2.0,merge nothing,restart torngatd,restart torngat-controller' \
  'installer, an extension without profiles and no previous one: removed, exit 1' \
  ext "$inst/new" 2026.2.0 none
# The rollback and the recovery accept a previous extension without profiles, one from before S1-9b,
# with a warning (owner's decision Q172 a): no stop, its agent runs as it did.
installer 1 'merge 2026.2.0,load 2026.2.0 bad,merge 2026.1.0,restart torngatd,restart torngat-controller' \
  'installer, the new profiles do not load and the previous extension has none: put back, exit 1' \
  eval 'in_place 2026.1.0 none; ext "$inst/new" 2026.2.0 bad'
ok 'installer, the previous extension has no profiles: the warning, nothing to finish by hand' \
  eval 'grep -q "has no AppArmor profiles for the agent" "$inst/err" && ! grep -q "To finish by hand" "$inst/err"'
installer 0 'merge 2026.1.0,merge 2026.2.0,load 2026.2.0 good,restart torngatd,restart torngat-controller' \
  'installer, an install cut short whose .prev has no profiles: put back with the warning, then installed' \
  eval 'left_as_prev 2026.1.0 none; ext "$inst/new" 2026.2.0 good'
ok 'installer, an install cut short whose .prev has no profiles: the warning' \
  grep -q 'has no AppArmor profiles for the agent' "$inst/err"
installer 0 'merge 2026.2.0,load 2026.2.0 good,restart torngatd,restart torngat-controller' \
  'installer, the first extension with profiles over one without: installed' \
  eval 'in_place 2026.1.0 none; ext "$inst/new" 2026.2.0 good'
# The agent masked for maintenance (owner's decision Q227 b): the install completes, the agent is not
# restarted and the installer says so, the controller program's try-restart still asked; the same
# after a refusal.
installer 0 'merge 2026.2.0,load 2026.2.0 good,restart torngat-controller' \
  'installer, the agent masked: installed, not restarted, exit 0' \
  eval 'touch "$inst/var/masked"; in_place 2026.1.0 good; ext "$inst/new" 2026.2.0 good'
ok 'installer, the agent masked: said so, with how it starts' \
  eval 'grep -q "torngatd is masked for maintenance: not restarted" "$inst/err" && grep -qF "systemctl unmask --runtime torngatd" "$inst/err" && ! grep -q "is masked\.$" "$inst/err"'
installer 1 'merge 2026.2.0,load 2026.2.0 bad,merge 2026.1.0,load 2026.1.0 good,restart torngat-controller' \
  'installer, the agent masked, the new profiles do not load: the previous one back, not restarted, exit 1' \
  eval 'touch "$inst/var/masked"; in_place 2026.1.0 good; ext "$inst/new" 2026.2.0 bad'
ok 'installer, the agent masked after a refusal: said so' grep -q 'torngatd is masked for maintenance' "$inst/err"
installer 0 'merge 2026.2.0,load 2026.2.0 good,restart torngatd,restart torngat-controller' \
  'installer, the agent not masked: no mask message' \
  eval 'in_place 2026.1.0 good; ext "$inst/new" 2026.2.0 good'
ok 'installer, the agent not masked: no mask message' eval '! grep -q "masked" "$inst/err"'
# The commands printed for a merge by hand (owner's decision Q179 a) load the profiles before the
# agent's restart, go on when the merged extension has none, and stop when they do not load. Run
# here as printed, with the stand-ins, after the files a stop left.
installer 1 '' 'installer, a .prev beside another file in place: stops with the commands to choose' \
  eval 'in_place 2026.1.0 good; left_as_prev 2026.0.9 good; ext "$inst/new" 2026.2.0 good'
hand_merge=$(grep -o 'systemctl reset-failed systemd-sysext.*' "$inst/err" | head -1)
ok 'installer, the printed merge found' test -n "$hand_merge"
merged_by_hand() { # PROFILES [masked]: the calls of the printed merge, with PROFILES in place
  rm -rf "$inst/usr/lib/extension-release.d" "$inst/usr/lib/torngat/apparmor.d" "$inst/calls" "$inst/var/masked"
  mkdir -p "$inst/usr/lib/extension-release.d"
  touch "$inst/calls"
  [ -z "${2:-}" ] || touch "$inst/var/masked"
  in_place 2026.1.0 "$1"
  INST=$inst PATH=$inst/bin:$PATH sh -c "$hand_merge" >"$inst/hand.out" 2>&1 || echo "failed" >>"$inst/calls"
  paste -sd, "$inst/calls"
}
report 'merge 2026.1.0,load 2026.1.0 good,restart torngatd,restart torngat-controller' "$(merged_by_hand good)" \
  'installer, the printed merge, profiles that load: loaded, then the restarts'
for kind in none link; do
  report 'merge 2026.1.0,restart torngatd,restart torngat-controller' "$(merged_by_hand $kind)" \
    "installer, the printed merge, an extension without profiles ($kind): no load, the restarts"
done
report 'merge 2026.1.0,load 2026.1.0 bad,failed' "$(merged_by_hand bad)" \
  'installer, the printed merge, profiles that do not load: stops before the restarts'
# Q227 b: the printed merge with the agent masked: no failure, the agent left masked, said so.
report 'merge 2026.1.0,load 2026.1.0 good,restart torngat-controller' "$(merged_by_hand good masked)" \
  'installer, the printed merge, the agent masked: loaded, the agent not restarted, no failure'
ok 'installer, the printed merge, the agent masked: said so' grep -q 'torngatd is masked for maintenance' "$inst/hand.out"
# And the printed load (a stop on the profiles), run as printed with the agent masked.
installer 1 'merge 2026.2.0,load 2026.2.0 bad,merge 2026.1.0,load 2026.1.0 bad,restart torngatd,restart torngat-controller' \
  'installer, the previous profiles do not load again either (for the printed load)' \
  eval 'in_place 2026.1.0 bad; ext "$inst/new" 2026.2.0 bad'
hand_load=$(grep -o '^  systemctl reload-or-restart torngat-apparmor.*' "$inst/err" | head -1)
ok 'installer, the printed load found' test -n "$hand_load"
in_place 2026.1.0 good
INST=$inst PATH=$inst/bin:$PATH systemctl restart systemd-sysext # merged, as the stop leaves it
: >"$inst/calls"; touch "$inst/var/masked"
INST=$inst PATH=$inst/bin:$PATH sh -c "$hand_load" >"$inst/hand.out" 2>&1 || echo "failed" >>"$inst/calls"
report 'load 2026.1.0 good,restart torngat-controller' "$(paste -sd, "$inst/calls")" \
  'installer, the printed load, the agent masked: loaded, the agent not restarted, no failure'
ok 'installer, the printed load, the agent masked: said so' grep -q 'torngatd is masked for maintenance' "$inst/hand.out"
rm -f "$inst/var/masked"

# apparmor-root (#144 step 1, S1-9b, owner's decision Q73 a): the rule that denies the agent the
# root's device, from the device of / (a stand-in mountpoint), with /sys/dev/block and its output
# directory moved under a tree of its own, laid out as sysfs (/sys/dev/block/MAJ:MIN a link to the
# device's directory, which has dm/name for a device-mapper node).
rr=$tmp/rootrule
mkdir -p "$rr/bin" "$rr/sys/dev/block"
sed -e "s|/sys/dev/block|$rr/sys/dev/block|g" -e "s|/run/torngat-apparmor|$rr/run/torngat-apparmor|g" \
  image/mkosi.extra/usr/lib/torngat/apparmor-root >"$tmp/apparmor-root"
report "" "$(stray "$tmp/apparmor-root" "$rr")" 'root rule, every path it looks at is moved under the test tree'
printf '#!/bin/sh\n[ "$*" = "-d /" ] && [ -n "$ROOT_DEV" ] && echo "$ROOT_DEV"\n' >"$rr/bin/mountpoint"
chmod +x "$rr/bin/mountpoint"
blockdev() { # MAJ:MIN NAME [DM-NAME]: a block device; with DM-NAME, a device-mapper one
  mkdir -p "$rr/sys/devices/virtual/block/$2"
  [ $# = 2 ] || { mkdir "$rr/sys/devices/virtual/block/$2/dm"; echo "$3" >"$rr/sys/devices/virtual/block/$2/dm/name"; }
  ln -s "../../devices/virtual/block/$2" "$rr/sys/dev/block/$1"
}
blockdev 253:3 dm-3 root; blockdev 253:10 dm-10 root; blockdev 253:4 dm-4 usr; blockdev 8:2 sda2
# root_rule WANT(the file's text, or refused) LABEL DEVICE-OF-/ (empty: mountpoint fails)
root_rule() {
  local got d=$rr/run/torngat-apparmor
  rm -rf "$rr/run"
  if ROOT_DEV=$3 PATH=$rr/bin:$PATH sh "$tmp/apparmor-root" 2>/dev/null; then
    got=$(cat "$d/root-device")
    [ "$(ls -A "$d")" = root-device ] && [ "$(stat -c %a "$d" "$d/root-device" | paste -sd' ')" = '755 644' ] ||
      got="$got, but: $(ls -lA "$d" | paste -sd' ')"
  else
    got=refused
    [ -z "$(ls -A "$d" 2>/dev/null)" ] || got="refused, but left $(ls -A "$d" | paste -sd' ')"
  fi
  report "$1" "$got" "$2"
}
root_rule 'deny /dev/dm-3 rwklmx,  # 253:3' 'root rule, the root on dm-3: its one rule' 253:3
root_rule 'deny /dev/dm-10 rwklmx,  # 253:10' 'root rule, the root on dm-10: dm-10, not dm-1' 253:10
root_rule refused 'root rule, a device-mapper node not named root: refused, no file' 253:4
root_rule refused 'root rule, not a device-mapper node: refused, no file' 8:2
root_rule refused 'root rule, no such device: refused, no file' 253:99
root_rule refused 'root rule, mountpoint fails: refused, no file' ''
root_rule refused 'root rule, not a device number: refused, no file' '../../devices/virtual/block/dm-3'
root_rule refused 'root rule, two lines: refused, no file' $'253:3\n253:3'
# The file appears only by a rename: a stand-in mv, on the script's PATH, records whether the final
# name existed and what the file it renames holds, then renames it with the real mv (or fails, with
# MV_FAIL set: the final name never appears).
printf '#!/bin/sh\nfor a; do :; done\n[ "${a##*/}" != root-device ] || { [ -e "$a" ] && echo exists >>"$MV_LOG" || cat -- "$(dirname "$a")/.root-device.new" >>"$MV_LOG"; }\n[ -z "${MV_FAIL:-}" ] || exit 1\nexec %s "$@"\n' \
  "$(command -v mv)" >"$rr/bin/mv"
chmod +x "$rr/bin/mv"
rm -rf "$rr/run" "$rr/mv.log"
ROOT_DEV=253:3 MV_LOG=$rr/mv.log PATH=$rr/bin:$PATH sh "$tmp/apparmor-root" 2>/dev/null || true
report 'deny /dev/dm-3 rwklmx,  # 253:3|deny /dev/dm-3 rwklmx,  # 253:3' \
  "$(cat "$rr/mv.log" 2>/dev/null)|$(cat "$rr/run/torngat-apparmor/root-device" 2>/dev/null)" \
  'root rule, the file appears by renaming a whole one onto a name that did not exist'
rm -rf "$rr/run" "$rr/mv.log"
got=exit-0
ROOT_DEV=253:3 MV_LOG=$rr/mv.log MV_FAIL=1 PATH=$rr/bin:$PATH sh "$tmp/apparmor-root" 2>/dev/null || got=refused
[ ! -e "$rr/run/torngat-apparmor/root-device" ] || got="$got, but root-device written"
report refused "$got" 'root rule, the rename fails: refused, no root-device'

# apparmor-load (#144 step 1, S1-9b): compiles every profile, then loads them, the second step only
# when the first passed. A stand-in apparmor_parser records each call's arguments and fails at the
# call FAIL_AT names, with status 3 at the first, 4 at the second.
ld=$tmp/loader
mkdir -p "$ld/bin"
printf '#!/bin/sh\necho "$*" >>"$LD/calls"\nn=$(wc -l <"$LD/calls")\n[ "$n" != "$FAIL_AT" ] || exit $((n + 2))\n' \
  >"$ld/bin/apparmor_parser"
chmod +x "$ld/bin/apparmor_parser"
parse='--config-file /usr/lib/torngat/apparmor-parser.conf --skip-cache'
profiles='--base /usr/lib/torngat/apparmor.d /usr/lib/torngat/apparmor.d/torngat-agent'
loader() { # WANT-EXIT WANT-CALLS LABEL FAIL_AT
  local rc=0
  : >"$ld/calls"
  LD=$ld FAIL_AT=$4 PATH=$ld/bin:$PATH sh image/mkosi.extra/usr/lib/torngat/apparmor-load 2>/dev/null || rc=$?
  report "exit $1: $2" "exit $rc: $(paste -sd'|' "$ld/calls")" "$3"
}
loader 0 "$parse --skip-kernel-load $profiles|$parse --replace $profiles" 'loader, compiles, then loads' 0
loader 3 "$parse --skip-kernel-load $profiles" 'loader, the compile fails: nothing loaded, its status' 1
loader 4 "$parse --skip-kernel-load $profiles|$parse --replace $profiles" 'loader, the load fails: its status' 2

# The agent's profiles parse and compile as the loader compiles them (#144 step 1, S1-9b, owner's
# decision Q145 a): image/sysext/check-profiles.sh, which the extension's build runs, with the
# loader's first step and a stand-in for the root device's rule. Needs apparmor_parser: without it
# the cases are skipped, said on a NOTE line (CI's runner has it).
profiles_check() { # WANT LABEL DIR
  local got=fail
  ! image/sysext/check-profiles.sh "$3" >/dev/null 2>&1 || got=pass
  report "$1" "$got" "$2"
}
if command -v apparmor_parser >/dev/null; then
  shipped=image/sysext/tree/usr/lib/torngat/apparmor.d
  profiles_check pass 'profile, the shipped profiles parse' "$shipped"
  ok 'profile, the shipped profiles are there (the cases below change a copy)' test -f "$shipped/torngat-agent"
fi
if command -v apparmor_parser >/dev/null && [ -f "$shipped/torngat-agent" ]; then
  pd=$tmp/profiles
  rm -rf "$pd"; cp -a "$shipped" "$pd"; printf 'not a rule\n' >>"$pd/rules/nft"
  profiles_check fail 'profile, a rule that does not parse: refused' "$pd"
  rm -rf "$pd"; cp -a "$shipped" "$pd"; sed -i 's|include <rules/ip>|include "rules/ip"|' "$pd/torngat-agent"
  profiles_check fail 'profile, a quoted relative include (it does not load under the loader): refused' "$pd"
  rm -rf "$pd"; cp -a "$shipped" "$pd"; sed -i 's|^\( *\)include "/run/torngat-apparmor/root-device"|\1include if exists "/run/torngat-apparmor/root-device"|' "$pd/torngat-agent"
  profiles_check fail 'profile, the root device'"'"'s rule included only if it exists: refused' "$pd"
  rm -rf "$pd"; cp -a "$shipped" "$pd"; rm "$pd/rules/zfs"
  profiles_check fail 'profile, a rule file missing: refused' "$pd"
  # Q222 a: profiles without one of the denials of the password hashes (with their backups), the
  # old passwords or the SSH host keys are refused, and so is the narrower rule of before. So are
  # profiles without the denial of the directory of any of the controller's programs (#144, #571).
  for want in 'deny /var/lib/torngat-controller{,/**} rwklmx,' \
    'deny /var/lib/torngat-controller-serve{,/**} rwklmx,' \
    'deny /var/lib/torngat-controller-platform{,/**} rwklmx,' \
    'deny /var/lib/torngat-controller-tenant{,/**} rwklmx,' \
    'deny /etc/{shadow,gshadow}* rwklmx,' 'deny /etc/nshadow rwklmx,' \
    'deny /etc/security/opasswd* rwklmx,' 'deny /etc/ssh/ssh_host_* rwklmx,'; do
    ok "profile, rules/base has: $want" grep -qxF -- "$want" "$shipped/rules/base"
    rm -rf "$pd"; cp -a "$shipped" "$pd"; grep -vxF -- "$want" "$shipped/rules/base" >"$pd/rules/base"
    profiles_check fail "profile, without: $want: refused" "$pd"
  done
  rm -rf "$pd"; cp -a "$shipped" "$pd"
  sed -i 's|^deny /etc/{shadow,gshadow}\* rwklmx,$|deny /etc/{shadow,gshadow}{,-} rwklmx,|' "$pd/rules/base"
  profiles_check fail 'profile, the password hashes denied without their backups: refused' "$pd"
  # No include of the root device's rule at all: refused with its own message (not a silent stop).
  rm -rf "$pd"; cp -a "$shipped" "$pd"; sed -i '/root-device/d' "$pd/torngat-agent"
  said=$(image/sysext/check-profiles.sh "$pd" 2>&1 >/dev/null || true)
  case $said in *"the root device's rule must be included as"*"(found: nothing)"*) said=refused-saying-why ;; esac
  report refused-saying-why "$said" 'profile, no include of the root device'"'"'s rule: refused, saying why'
  rm -rf "$pd"
fi
command -v apparmor_parser >/dev/null ||
  echo "NOTE  profile, ...: no apparmor_parser on this machine, the parse cases are skipped"

# image/tools/check-initrd, which build.sh runs on the initrd of each UKI: initrds made here as mkosi
# makes them (a zstd-compressed cpio archive), with the masks image/initrd/mkosi.extra ships.
initrd() { # LABEL WANT(pass|fail) MESSAGE [SETUP-COMMAND...]
  local label=$1 want=$2 msg=$3 r=$tmp/initrd u err got
  shift 3
  rm -rf "$r" && mkdir -p "$r/usr/lib/systemd/system/sockets.target.wants" "$r/etc/systemd/system/sysinit.target.wants"
  for u in systemd-sysext.service systemd-sysext@.service systemd-sysext.socket systemd-sysext-initrd.service \
    systemd-confext.service systemd-confext-initrd.service; do
    ln -s /dev/null "$r/usr/lib/systemd/system/$u"
  done
  ln -s ../systemd-sysext.socket "$r/usr/lib/systemd/system/sockets.target.wants/systemd-sysext.socket"
  ln -s /usr/lib/systemd/system/systemd-sysext.service "$r/etc/systemd/system/sysinit.target.wants/systemd-sysext.service"
  : >"$r/usr/lib/systemd/system/systemd-journald.service"
  (cd "$r" && "$@")
  (cd "$r" && find . | cpio -o -H newc --quiet | zstd -q -c) >"$tmp/initrd.zst"
  err=$(image/tools/check-initrd "$tmp/initrd.zst" 2>&1) && got=pass || got=fail
  if [ "$got" = fail ] && [[ $err != *"$msg"* ]]; then got="fail with: $err"; fi
  report "$want" "$got" "$label"
}
initrd 'initrd: every sysext and confext unit masked' pass '' true
mkdir -p "$tmp/more/usr/lib/firmware" && : >"$tmp/more/usr/lib/firmware/x.bin"
(cd "$tmp/more" && find . | cpio -o -H newc --quiet | zstd -q -c) >>"$tmp/initrd.zst"
err=$(image/tools/check-initrd "$tmp/initrd.zst" 2>&1) && got=pass || got="fail with: $err"
report pass "$got" 'initrd: followed by another archive, as in a UKI'
initrd 'initrd: systemd-sysext-initrd.service not masked' fail 'units that can merge extensions' \
  sh -c 'rm usr/lib/systemd/system/systemd-sysext-initrd.service && : >usr/lib/systemd/system/systemd-sysext-initrd.service'
initrd 'initrd: a new confext unit, not masked' fail 'units that can merge extensions' \
  sh -c ': >usr/lib/systemd/system/systemd-confext-global.service'
initrd 'initrd: a mask linked elsewhere than /dev/null' fail 'units that can merge extensions' \
  sh -c 'rm usr/lib/systemd/system/systemd-confext.service && ln -s /dev/zero usr/lib/systemd/system/systemd-confext.service'
initrd 'initrd: a shipped mask missing (another archive?)' fail 'systemd-sysext.socket is not masked' \
  rm usr/lib/systemd/system/systemd-sysext.socket
initrd 'initrd: the systemd-sysext program' fail 'programs that can merge extensions' \
  sh -c 'mkdir -p usr/bin && : >usr/bin/systemd-sysext'
initrd 'initrd: the systemd-confext program (a link)' fail 'programs that can merge extensions' \
  sh -c 'mkdir -p usr/bin && ln -s systemd-sysext usr/bin/systemd-confext'
initrd 'initrd: other systemd programs' pass '' \
  sh -c 'mkdir -p usr/bin && : >usr/bin/systemd-dissect && : >usr/bin/systemd-sysext.bak'
printf 'not an archive' >"$tmp/initrd.zst"
err=$(image/tools/check-initrd "$tmp/initrd.zst" 2>&1) && got=pass || got=fail
[[ $got == pass || $err == *'cannot read'* ]] || got="fail with: $err"
report fail "$got" 'initrd: not a zstd-compressed cpio archive'

echo "image-keys: $pass passed, $fail failed"
((fail == 0))
