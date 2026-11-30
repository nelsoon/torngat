#!/usr/bin/env bash
# Table test for the signing key checks of image/build.sh (--check-keys: no mkosi, no root), and for
# the full build's order (stub tools: nothing runs before the key checks passed). Every key is a
# throwaway one made in a temporary directory, and none is ever printed.
# Usage: scripts/test-image-keys.sh
set -euo pipefail
cd "$(dirname "$0")/.."
build=$PWD/image/build.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0 n=0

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
# check EXPECT(pass|fail) LABEL MESSAGE-PART [build.sh ARGS...]: also checks that a refused build
# left the key directory as it was.
check() {
  local want=$1 label=$2 part=$3 rc got err before
  shift 3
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

err=$("$build" --check-keys --keys 2>&1 >/dev/null) && got=pass || got=fail
[[ $err == *'--keys needs a directory'* ]] || got="fail with: $err"
report fail "$got" '--keys without a directory'

# Build order: the full build (not --check-keys) of a copy of build.sh, in a tree with a stub
# sysext/build.sh, and stub tools first on PATH. Every stub logs its call; none signs anything.
tree=$tmp/tree stubs=$tmp/stubs calls=$tmp/calls
# Found before the stubs are on PATH: the openssl stub runs this one.
real_openssl=$(command -v openssl)
mkdir -p "$tree/image/sysext" "$stubs"
cp Cargo.toml "$tree/"
cp image/build.sh "$tree/image/"
: >"$tmp/torngatd"
cat >"$stubs/stub" <<'EOF'
#!/usr/bin/env bash
# Logs its call, then does the least the build needs to go on; the first check after mkosi fails.
printf '%s\n' "${0##*/} $*" >>"$STUB_CALLS"
case ${0##*/} in
  id) echo 0 ;;
  openssl) exec "$REAL_OPENSSL" "$@" ;;
  build.sh) f=${0%/*}/platform.raw && : >"$f" && echo "$f" ;; # sysext/build.sh
  cert-to-efi-sig-list | sign-efi-sig-list) : >"${!#}" ;;
  mkosi) ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$stubs/stub"
ln -s "$stubs/stub" "$tree/image/sysext/build.sh"
for t in id openssl mkosi systemd-repart sbsign sbverify sign-efi-sig-list cert-to-efi-sig-list \
  sfdisk jq mcopy objcopy runuser xz strip dpkg-query; do
  ln -s stub "$stubs/$t"
done
# order EXPECT(refused|signed) LABEL [build.sh ARGS...]: refused means build.sh failed having run
# nothing but the key checks (id, reading certificates and the keys' public halves); signed means it
# went on to sign, and every key check came before its first other call.
order() {
  local want=$1 label=$2 got rc first last
  shift 2
  : >"$calls"
  PATH=$stubs:$PATH STUB_CALLS=$calls REAL_OPENSSL=$real_openssl TMPDIR=$tmp \
    SUDO_UID=65534 SUDO_GID=65534 SUDO_USER=nobody \
    "$tree/image/build.sh" --torngatd "$tmp/torngatd" --keys "$d" "$@" >/dev/null 2>&1 && rc=0 || rc=$?
  first=$(awk '!/^(id|openssl (x509|pkey)) / { print NR; exit }' "$calls")
  last=$(awk '/^openssl pkey / { n = NR } END { print n + 0 }' "$calls")
  if [ -z "$first" ]; then
    got=refused
    [ "$rc" != 0 ] || got='exit 0 without signing'
  elif ((last == 0 || last > first)); then
    got="$(sed -n "${first}p" "$calls" | cut -d' ' -f1) called before a key check"
  elif grep -q '^sign-efi-sig-list ' "$calls" && grep -q '^mkosi ' "$calls"; then
    got=signed
  else
    got="ran $(awk '!/^(id|openssl (x509|pkey)) / { print $1 }' "$calls" | paste -sd' '), then stopped"
  fi
  report "$want" "$got" "$label"
}
new; release "$d"
order signed 'build order, release: key checks first, then signing'
new; devpair "$d"
order signed 'build order, dev: key checks first, then signing' --dev
new; release "$d"; pair "$d" other "/CN=test other"; cp "$d/other.key" "$d/signing.key"
order refused 'build order, key that is not the certificate'"'"'s: nothing run'
new; devpair "$d"; for f in signing pcr; do cp "$d/dev-$f.key" "$d/$f.key"; cp "$d/dev-$f.crt" "$d/$f.crt"; done
order refused 'build order, development pairs at the release names: nothing run'
new; release "$d"; chmod 640 "$d/signing.key"
order refused 'build order, --zfs, signing key not mode 600: nothing run' --zfs

echo "image-keys: $pass passed, $fail failed"
((fail == 0))
