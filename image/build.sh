#!/usr/bin/env bash
# Builds the Torngat host image (and the platform extension it ships with). Needs root (mkosi),
# mkosi 25 or later, systemd-repart 257 or later,
# systemd-ukify, erofs-utils, sbsigntool, efitools, binutils, mtools, fdisk, jq, cpio, zstd and apparmor (and
# xz-utils with --zfs).
#
#   sudo image/build.sh --torngatd PATH --formulas PATH --pages TAR [--version V] [--authorized-keys FILE] [--zfs] [--dev]
#                       [--keys DIR]
#   image/build.sh --check-keys [--dev] [--keys DIR]
#
#   --torngatd PATH         torngatd binary built for Debian 13 (cargo build --release -p torngatd)
#   --formulas PATH         the formula program (formulas/README.md); refused without it: a controller that
#                           cannot check customers' formulas refuses what their limits are about
#   --pages TAR             the pages of the web interface (scripts/release/build-pages.sh); a --dev build goes
#                           on without them, and its web program stays inactive
#   --version V             image and extension version, a release version like 2026.1.0
#                           (default: the workspace version). The release name is always the
#                           workspace's (workspace.metadata.torngat.release-name).
#   --authorized-keys FILE  SSH public keys allowed to log in as root
#   --zfs                   compile the ZFS kernel modules and include ZFS (see README.md: do not give
#                           such an image to others without legal advice)
#   --dev                   root autologin on the console, and the test switch torngat.test.stage-stop
#                           on the signed command line (lab images only)
#   --keys DIR              where the signing keys are (default: keys/ next to this script)
#   --check-keys            only pick and check the signing keys (creating development pairs as a
#                           --dev build would), then stop; needs neither root nor the programs
#
# Signing: DIR/signing.{key,crt} and DIR/pcr.{key,crt}, or DIR/dev-signing.* and DIR/dev-pcr.* with
# --dev. A release build refuses to start without them and never creates them; a --dev build creates
# development pairs when both files of a pair are missing. A development certificate has
# OU=development in its subject: a --dev build needs it, a release build refuses a certificate whose
# subject mentions development at all. Both refuse a certificate with the public key of another
# certificate in DIR (signing, pcr, dev-signing, dev-pcr). A release build also refuses a certificate
# whose SHA-256 (DER form) is not pinned in release/fingerprints, and stops while nothing is pinned
# there; --check-keys checks that too. Both refuse a certificate file that is not exactly one PEM
# certificate, and a key directory owned by someone else than root or the caller, or writable by
# others. With --zfs, the key files must be root's (600), and the certificates, the key directory and
# every directory above it root's and writable by root only. The same key signs the boot loader and the UKI
# (Secure Boot; not the kernel inside the UKI, see tools/ukify), the /usr dm-verity root hash, and the platform extension; the certificate is installed in
# /usr/lib/verity.d so the host only merges extensions signed with it.
#
# Output in out/: torngat_V.raw (write it to a disk or USB stick, or boot it in a VM),
# torngat-platform_V.raw (the extension, also preinstalled in the image), and what an update of the
# host writes into the other /usr slot: torngat_V.efi (the UKI) and torngat_V.<type>.<UUID>.raw for
# the three partitions of /usr (usr-x86-64, usr-x86-64-verity, usr-x86-64-verity-sig; the partition's
# UUID as 32 hex digits).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$here/../Cargo.toml")
# The release name: the same reading and rule as api/src/release_name.rs, tested with the same cases by
# scripts/test-release-name.sh. Reading: the exact key in that section, the value up to the closing
# quote, a comment allowed after the header and after the value; two definitions give two lines
# (refused by the rule). Rule: ASCII only, whatever the caller's locale (LC_ALL=C for the match).
read_release_name() { sed -n '/^[[:space:]]*\[workspace\.metadata\.torngat\][[:space:]]*\(#.*\)\{0,1\}$/,/^[[:space:]]*\[/s/^[[:space:]]*release-name[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*\(#.*\)\{0,1\}$/\1/p' "$1"; }
valid_release_name() { local LC_ALL=C; [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]]; }
release_name=$(read_release_name "$here/../Cargo.toml")
# The version: a release version, as `Version::parse` in crates/hostupdate/src/version.rs reads it (the
# same grammar as valid_version in scripts/release/lib.sh): an update names the boot image
# torngat_<version>.efi and the node parses the name back, so any other version would build an image
# whose later updates the node cannot read. crates/hostupdate/tests/scripts.rs runs this definition and
# the parser on the same cases.
valid_version() { local LC_ALL=C; [[ $1 =~ ^[0-9]{4}\.[1-9][0-9]{0,2}\.(0|[1-9][0-9]{0,3})$ ]]; }
dev=
zfs=
keys_file=
formulas=
pages=
keys=$here/keys
check_keys=
die() { echo "build.sh: $*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case $1 in
    --torngatd) bin=$2; shift 2 ;;
    --formulas) [ -n "${2:-}" ] || die "--formulas needs a path"; formulas=$2; shift 2 ;;
    --pages) [ -n "${2:-}" ] || die "--pages needs a path"; pages=$2; shift 2 ;;
    --version) version=$2; shift 2 ;;
    --authorized-keys) keys_file=$2; shift 2 ;;
    --zfs) zfs=1; shift ;;
    --dev) dev=1; shift ;;
    --keys) [ -n "${2:-}" ] || die "--keys needs a directory"; keys=$(realpath -m -- "$2"); shift 2 ;;
    --check-keys) check_keys=1; shift ;;
    *) echo "build.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done
valid_version "$version" || die "the version must be a release version, year.release.revision (a four-digit year, the release of that year from 1, the revision from 0, no leading zeros), like 2026.1.0: '$version'"
valid_release_name "$release_name" || die "release-name in Cargo.toml is missing, defined twice or not valid (1 to 32 of letters, digits, '.', '_', '-', the first a letter or digit): '$release_name'"
if [ -z "$check_keys" ]; then
  : "${bin:?--torngatd is required}" "${formulas:?--formulas is required (formulas/README.md)}"
  [ -n "$pages$dev" ] || die "--pages is required: the pages of the web interface (scripts/release/build-pages.sh)"
  [ "$(id -u)" = 0 ] || die "run as root (mkosi needs it)"
  [ -z "$zfs" ] || [ "${SUDO_UID:-0}" != 0 ] || die "with --zfs, run with sudo from a normal user (who compiles ZFS)"
fi

# Dev images let anyone log in as root: machines that trust the other key must not boot them, and a
# release image must never be signed with a key made by this script.
key=$keys/${dev:+dev-}signing.key
cert=$keys/${dev:+dev-}signing.crt
pcr_key=$keys/${dev:+dev-}pcr.key
pcr_cert=$keys/${dev:+dev-}pcr.crt
make_pair() { # KEY CERT RSA-BITS COMMON-NAME
  if [ ! -e "$1" ] && [ ! -e "$2" ]; then
    [ -n "$dev" ] || die "no $1 and $2: a release build needs them and never creates them"
    echo "build.sh: creating a development key in $1" >&2
    (umask 077 && mkdir -p "$keys" &&
      openssl req -new -x509 -newkey "rsa:$3" -nodes -sha256 -days 3650 \
        -subj "/OU=development/CN=$4" -keyout "$1" -out "$2" 2>/dev/null)
  fi
  [ -e "$1" ] && [ -e "$2" ] || die "need both $1 and $2"
}
pubkey() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null; }
# Reads only the key's public half. The subject marks a development certificate, the file name does
# not: copied or renamed, it is still refused. Each key has one use: no two certificates in the
# directory may have the same key.
check_pair() { # KEY CERT
  local pub subject c other_pub pem
  # One attribute per line, escaped: no value can make a line of its own.
  pub=$(pubkey "$2") && subject=$(openssl x509 -in "$2" -noout -subject \
    -nameopt sep_multiline,sname,esc_2253,esc_ctrl,esc_msb 2>/dev/null) || die "cannot read the certificate $2"
  # The file is installed whole, and openssl reads only its first certificate: it must be that one
  # certificate as openssl writes it, with nothing else around it but whitespace.
  pem=$(tr '\0' '!' <"$2") && pem=${pem#"${pem%%[![:space:]]*}"} && pem=${pem%"${pem##*[![:space:]]}"}
  [ "$pem" = "$(openssl x509 -in "$2" 2>/dev/null)" ] ||
    die "$2 must hold one PEM certificate, as openssl writes it, and nothing else"
  [ "$(openssl pkey -in "$1" -pubout 2>/dev/null)" = "$pub" ] || die "$1 is not the key of $2"
  if [ -n "$dev" ]; then
    grep -qxF '    OU=development' <<<"$subject" ||
      die "$2 is not a development certificate (no OU=development in its subject)"
  else
    [[ ${subject,,} != *development* ]] || die "$2 is a development certificate: ${subject//$'\n'/ }"
  fi
  for c in "$keys"/{signing,pcr,dev-signing,dev-pcr}.crt; do
    [ "$c" != "$2" ] && [ -e "$c" ] || continue
    other_pub=$(pubkey "$c") || die "cannot read the certificate $c"
    [ "$other_pub" != "$pub" ] || die "$2 has the same key as $c"
  done
}
# A release build takes only the certificates pinned in release/fingerprints: one line per name,
# as sha256sum prints the hash of the certificate's DER form; # comments and blank lines are skipped.
pins=$here/release/fingerprints
check_pins() { # CERT...
  local line n=0 c fp LC_ALL=C # [0-9a-f] and the digest stay ASCII, whatever the locale
  local -A pin=()
  [ -r "$pins" ] || die "cannot read $pins"
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    [[ $line =~ ^[[:space:]]*(#.*)?$ ]] && continue
    [[ $line =~ ^([0-9a-f]{64})\ \ (signing\.crt|pcr\.crt)$ ]] && [ -z "${pin[${BASH_REMATCH[2]}]:-}" ] ||
      die "$pins line $n: not '<sha256 of the DER certificate>  signing.crt' or '...  pcr.crt', each once"
    pin[${BASH_REMATCH[2]}]=${BASH_REMATCH[1]}
  done <"$pins"
  ((${#pin[@]})) || die "no pinned release certificates in $pins: a release build needs them"
  for c; do
    fp=$(openssl x509 -in "$c" -outform DER 2>/dev/null | sha256sum) || die "cannot read the certificate $c"
    [ "${pin[${c##*/}]:-}" = "${fp%% *}" ] || die "$c (SHA-256 ${fp%% *}) is not pinned in $pins"
  done
}
# private UIDS PATH...: each PATH is owned by one of UIDS (an ERE such as 0|1000), and no one else may
# write to it. The files are checked here and used by path later: whoever could write them, or the
# directory they are in, could put other ones in their place.
private() {
  local uids=$1 out i=0 p
  local -a st
  shift
  out=$(stat -c '%u %a' "$@") || die "cannot read the owner and mode of $*"
  mapfile -t st <<<"$out"
  for p; do
    [[ ${st[i]% *} =~ ^($uids)$ ]] && (((8#${st[i]#* } & 8#022) == 0)) ||
      die "$p must be owned by uid ${uids//|/ or }, and writable by its owner only"
    i=$((i + 1))
  done
}
# Before make_pair writes there (as root): the key directory, or if it is missing the directory it
# would be made in.
p=$keys
while [ ! -e "$p" ] && [ ! -L "$p" ]; do p=${p%/*}; p=${p:-/}; done
private "0|${SUDO_UID:-$(id -u)}" "$p"
make_pair "$key" "$cert" 3072 "Torngat development image signing"
# The TPM checks this one's signatures: 2048 bits is what every TPM supports.
make_pair "$pcr_key" "$pcr_cert" 2048 "Torngat development PCR policy signing"
check_pair "$key" "$cert"
check_pair "$pcr_key" "$pcr_cert"
[ -n "$dev" ] || check_pins "$cert" "$pcr_cert"
if [ -n "$check_keys" ]; then
  echo "build.sh: keys are good: $cert $pcr_cert"
  exit 0
fi
# ZFS is compiled as a normal user (see zfs/mkosi.conf), who must not be able to read the keys, nor
# change a certificate or replace the key directory or a directory above it. Checked here, before
# anything is signed with them.
if [ -n "$zfs" ]; then
  [ "$(stat -c '%u %a' "$key" "$pcr_key" | sort -u)" = "0 600" ] ||
    die "$key and $pcr_key must be root's, mode 600"
  dirs=() p=$keys
  while [ "$p" != / ]; do dirs+=("$p"); p=${p%/*}; p=${p:-/}; done
  private 0 "$cert" "$pcr_cert" "${dirs[@]}" /
fi
# Compared again once the image is built, so that a file changed meanwhile is found.
sums=$(sha256sum "$key" "$cert" "$pcr_key" "$pcr_cert")

out=$here/out
sysext=$("$here/sysext/build.sh" --torngatd "$bin" --formulas "$formulas" --pages "$pages" \
  --version "$version" --key "$key" --cert "$cert" --out "$out")

extra=$(mktemp -d)
mkdir "$extra.initrd" "$extra.zfs" "$extra.sign"
trap 'rm -rf "$extra" "$extra.initrd" "$extra.zfs" "$extra.sign" "$extra.usr"' EXIT
# The extra tree's own modes are copied onto the image: / must stay 0755, /root 0700.
chmod 0755 "$extra"
install -D -m 0644 "$cert" "$extra/usr/lib/verity.d/torngat.crt"
install -D -m 0644 "$sysext" "$extra/var/lib/extensions/torngat-platform.raw"
# A switch that makes the boot check fail, for the fallback test (test/trial-boot.sh): a UKI with
# torngat.test.boot-check=fail on its signed command line. Never in a release image (check-usr.sh,
# once it is built).
dev_hook=lib/systemd/system/torngat-boot-check.service.d/50-dev-test.conf
if [ -n "$dev" ]; then
  install -d -m 0755 "$extra/usr/${dev_hook%/*}"
  cat >"$extra/usr/$dev_hook" <<'EOF'
# Development images only (image/build.sh --dev).
[Service]
ExecStartPre=/bin/sh -c '! grep -qwF torngat.test.boot-check=fail /proc/cmdline'
EOF
  chmod 0644 "$extra/usr/$dev_hook"
fi
# The AppArmor test switch and probe profile (#144 step 1, S1-9b; docs/SECURITY-NOTES.md N9). After
# each start and reload of the loader, the probe profile is loaded: the agent's own rules, under which
# a lab test runs any program (test/hardening.sh); and with torngat.test.apparmor=complain on the
# signed command line the agent's six again, in complain mode (a boot the boot check never passes).
# Never in a release image (check-usr.sh).
aa_hook=lib/systemd/system/torngat-apparmor.service.d/50-dev-test.conf
aa_dev=lib/torngat/apparmor-dev
aa_probe=lib/torngat/apparmor-dev.d/torngat-agent-probe
if [ -n "$dev" ]; then
  install -d -m 0755 "$extra/usr/${aa_hook%/*}" "$extra/usr/${aa_probe%/*}"
  cat >"$extra/usr/$aa_hook" <<'EOF'
# Development images only (image/build.sh --dev).
[Service]
ExecStartPost=/usr/lib/torngat/apparmor-dev
ExecReload=/usr/lib/torngat/apparmor-dev
EOF
  cat >"$extra/usr/$aa_dev" <<'EOF'
#!/bin/sh
# Development images only (image/build.sh --dev): run after torngat-apparmor.service's start and
# reload. Loads the probe profile, with the loader's flags and the extension's directory as --base
# (it includes the agent's rules); with torngat.test.apparmor=complain on the command line, loads
# the agent's six again in complain mode.
set -eu
parse="apparmor_parser --config-file /usr/lib/torngat/apparmor-parser.conf --skip-cache --base /usr/lib/torngat/apparmor.d"
$parse --replace /usr/lib/torngat/apparmor-dev.d/torngat-agent-probe
if grep -qwF torngat.test.apparmor=complain /proc/cmdline; then
  $parse --replace --complain /usr/lib/torngat/apparmor.d/torngat-agent
fi
EOF
  cat >"$extra/usr/$aa_probe" <<'EOF'
# Development images only (image/build.sh --dev): the agent's rules (resolved under the platform
# extension's directory) and any program of /usr run under them, so that a lab test can try what a
# compromised agent would (test/hardening.sh); and what torngatd run --fake-storage needs, which the
# shipped profile does not allow (owner's decision Q169 a).
abi <abi/kernel-6.12-debian13>,

profile torngat-agent-probe {
  include <rules/base>
  include <rules/agent>
  include "/run/torngat-apparmor/root-device"
  /usr/{bin,sbin}/** ix,
  /dev/loop-control rw,
  /dev/loop[0-9]* rwk,
  /var/lib/torngat/fake/{,**} rw,
}
EOF
  chmod 0755 "$extra/usr/$aa_dev"
  chmod 0644 "$extra/usr/$aa_hook" "$extra/usr/$aa_probe"
fi
# For torngat-enroll-secure-boot: db and KEK are appended (-a), the platform key is self-signed.
sb=$extra/usr/lib/torngat/secure-boot
owner=7a3f2c1e-5d0b-4f6a-9c38-1b2e4d6f8a90 # says who added an entry; any fixed GUID
install -d -m 0755 "$extra/usr/lib/torngat" "$sb"
cert-to-efi-sig-list -g "$owner" "$cert" "$sb/esl"
sign_var() { sign-efi-sig-list "${@:2}" -g "$owner" -k "$key" -c "$cert" "$1" "$sb/esl" "$sb/$1.auth" >/dev/null; }
sign_var PK
sign_var KEK -a
sign_var db -a
chmod 0644 "$sb"/*.auth
rm "$sb/esl"
# What the kernel's scripts/sign-file does. The kernel trusts modules signed by a key in the firmware's
# db, where ours is.
sign_module() { # FILE
  openssl cms -sign -binary -noattr -nocerts -md sha256 -signer "$cert" -inkey "$key" \
    -in "$1" -outform DER -out "$extra.sign/sig"
  local size
  size=$(printf %08x "$(stat -c %s "$extra.sign/sig")")
  {
    cat "$extra.sign/sig"
    # struct module_signature: PKCS#7, then the signature's size, big endian.
    printf '\0\0\2\0\0\0\0\0'
    printf "\\x${size:0:2}\\x${size:2:2}\\x${size:4:2}\\x${size:6:2}"
    printf '~Module signature appended~\n'
  } >>"$1"
}
if [ -n "$keys_file" ]; then
  install -d -m 0700 "$extra/root" "$extra/root/.ssh"
  install -m 0600 "$keys_file" "$extra/root/.ssh/authorized_keys"
fi

args=(--image-version="$version" --environment="TORNGAT_RELEASE_NAME=$release_name" --extra-tree="$extra"
  --secure-boot-key="$key" --secure-boot-certificate="$cert"
  --verity-key="$key" --verity-certificate="$cert"
  --sign-expected-pcr-key="$pcr_key" --sign-expected-pcr-certificate="$pcr_cert"
  --initrd="$extra.initrd/initrd")
# The switch that lets a test stop `torngatd host-update stage` at a point of the boot image's install
# (test/host-update.sh scenario 12; the point is named per run). Appended to mkosi.conf's command line;
# a release build refuses any torngat.test. word (check-cmdline.sh) and the code honours it only under
# a development certificate. Checked on each UKI below.
stage_stop=torngat.test.stage-stop
[ -n "$dev" ] && args+=(--autologin=yes --kernel-command-line="$stage_stop")
cd "$here"
if [ -n "$zfs" ]; then
  # Compiled as a normal user: see zfs/mkosi.conf.
  chown "$SUDO_UID:$SUDO_GID" "$extra.zfs"
  runuser -u "$SUDO_USER" -- env HOME="$(getent passwd "$SUDO_UID" | cut -d: -f6)" \
    mkosi --directory zfs --output-directory "$extra.zfs" --output tree -f build
  tree=$extra.zfs/tree
  zfs_kernel=$(ls "$tree/usr/lib/modules")
  [[ $zfs_kernel =~ ^[0-9][0-9A-Za-z.+-]*$ ]] || die "unexpected kernel $zfs_kernel"
  zfs_version=$(dpkg-query --admindir="$tree/var/lib/dpkg" -W -f '${Version}' zfs-dkms)
  modules=$extra/usr/lib/modules/$zfs_kernel/updates
  # Every level is copied with its mode.
  install -d -m 0755 "$extra/usr/lib/modules" "${modules%/*}" "$modules"
  for m in spl zfs; do
    xz -dc "$tree/usr/lib/modules/$zfs_kernel/updates/dkms/$m.ko.xz" >"$extra.sign/$m.ko"
    # Also drops the signature made with dkms's throwaway key.
    strip --strip-debug -o "$modules/$m.ko" "$extra.sign/$m.ko"
    sign_module "$modules/$m.ko"
    chmod 0644 "$modules/$m.ko"
  done
  args+=(--package="zfsutils-linux=$zfs_version")
fi
mkosi --directory initrd --output-directory "$extra.initrd" --image-version="$version" -f build
# The partitions of an earlier build of this version have other UUIDs in their names: mkosi leaves them.
rm -f "$out/torngat_$version".usr-x86-64*.raw
mkosi "${args[@]}" -f build
# The checks below compare the image with these files: they must still be the ones checked, and the
# certificate installed in the image must be that one.
[ "$(sha256sum "$key" "$cert" "$pcr_key" "$pcr_cert")" = "$sums" ] &&
  cmp -s "$cert" "$extra/usr/lib/verity.d/torngat.crt" || die "the keys or certificates changed during the build"

# The boot loader and UKIs must be signed with our key (mkosi silently installs a loader signed by
# someone else when there is none it can sign). Nothing else may be: a signed kernel would boot with
# any initrd and command line.
# The ESP is the first partition.
offset=$(sfdisk -J "$out/torngat_$version.raw" | jq '.partitiontable.partitions[0].start * 512')
# The boot image goes on the ESP under the name an update gives it, torngat_<version>.efi (no boot
# counter): mkosi names it torngat-<kernel version>-<usr hash>.efi, which `torngatd host-update` does not
# read as a boot image (stage and cancel would miss it, and refuse to run while it is there). The name
# is neither signed nor measured; only the directory entry changes, not the file. There must be exactly
# one boot image, and the check at the end of this step requires it under that name.
esp_img=$out/torngat_$version.raw@@$offset
built=$(mdir -b -i "$esp_img" ::/EFI/Linux) || die "cannot list EFI/Linux on the ESP of the image"
[ "$(wc -l <<<"$built")" = 1 ] && [[ $built == ::/EFI/Linux/*.efi ]] ||
  die "the ESP must hold exactly one boot image in EFI/Linux, as a .efi file: $(echo $built)"
[ "$built" = "::/EFI/Linux/torngat_$version.efi" ] ||
  mren -i "$esp_img" "$built" "::/EFI/Linux/torngat_$version.efi" ||
  die "cannot rename the boot image on the ESP to torngat_$version.efi"
mkdir "$extra/esp"
mcopy -s -i "$out/torngat_$version.raw@@$offset" '::/*' "$extra/esp"
signed_by_us() { sbverify --cert "$cert" "$1" >/dev/null 2>&1; }
# For what must not be signed: looks at the signature's subject, so a file whose hash does not check
# out still counts.
subject=$(openssl x509 -in "$cert" -noout -subject -nameopt compat)
subject=${subject#subject=}
mentions_us() { sbverify --list "$1" 2>&1 | grep -qF "$subject"; }
mentions_us "$extra/esp/EFI/BOOT/BOOTX64.EFI" || die "cannot read signature subjects with sbverify"
for f in EFI/BOOT/BOOTX64.EFI EFI/systemd/systemd-bootx64.efi; do
  signed_by_us "$extra/esp/$f" || die "$f on the ESP is missing or not signed with $cert"
done
ukis=("$extra"/esp/EFI/Linux/*.efi)
mode=release
[ -z "$dev" ] || mode=dev
for f in "${ukis[@]}"; do
  signed_by_us "$f" || die "no UKI on the ESP, or not signed with $cert: ${f##*/}"
  section() { rm -f "$extra/section"; objcopy -O binary --only-section="$1" "$f" "$extra/section"; tr -d '\0' <"$extra/section"; }
  # The signed command line is what ties the UKI to this image's /usr and to the encrypted root.
  # root=, panic=30, nothing found by type, no test switch in a release build; no NUL but one at the
  # end (the kernel would stop at it), so that section's text is what the kernel reads.
  objcopy -O binary --only-section=.cmdline "$f" "$extra/cmdline"
  "$here/check-cmdline.sh" "$mode" "${f##*/}" <"$extra/cmdline"
  # And the kernel's lockdown, confidentiality mode, in dev and release builds alike (#144 step 1).
  "$here/check-lockdown.sh" "${f##*/}" <"$extra/cmdline"
  cmdline=" $(tr -d '\0' <"$extra/cmdline") "
  [[ $cmdline =~ \ usrhash=([0-9a-f]{64})\  ]] || die "no usrhash= in the command line of ${f##*/}"
  [ -z "$dev" ] || [[ $cmdline == *" $stage_stop "* ]] || die "no $stage_stop in the command line of ${f##*/} (a --dev build)"
  [ -z "${usrhash:-}" ] || [ "$usrhash" = "${BASH_REMATCH[1]}" ] || die "the UKIs are for different /usr"
  usrhash=${BASH_REMATCH[1]}
  # A policy for a later phase would let a substituted root unseal the disk key.
  [ "$(section .pcrsig | jq '[.[] | length] == [1]')" = true ] ||
    die "${f##*/} must have exactly one signed PCR policy"
  [ "$(section .pcrpkey)" = "$(openssl x509 -in "$pcr_cert" -noout -pubkey)" ] ||
    die "the PCR policy key in ${f##*/} is not $pcr_cert"
  objcopy -O binary --only-section=.initrd "$f" "$extra/initrd.check"
  "$here/tools/check-initrd" "$extra/initrd.check" || die "${f##*/}: its initrd could merge extensions"
  objcopy -O binary --only-section=.linux "$f" "$extra/linux"
  [ -s "$extra/linux" ] || die "no kernel in ${f##*/}"
  [ -z "$zfs" ] || [ "$(section .uname)" = "$zfs_kernel" ] ||
    die "the ZFS modules are for kernel $zfs_kernel, the image has $(section .uname)"
  ! mentions_us "$extra/linux" || die "the kernel inside ${f##*/} is signed with $cert"
done
find "$extra/esp" -type f >"$extra/files"
while IFS= read -r f; do
  case ${f#"$extra/esp/"} in
    loader/keys/* | *.addon.efi | *.cred | EFI/Linux/*/*) die "unexpected ${f#"$extra/esp/"} on the ESP" ;;
    EFI/BOOT/BOOTX64.EFI | EFI/systemd/systemd-bootx64.efi | EFI/Linux/*.efi) ;;
    *) ! mentions_us "$f" || die "${f#"$extra/esp/"} must not be signed with $cert" ;;
  esac
done <"$extra/files"

# Disk layout 1 (image/README.md), exactly: the ESP (512 MiB), then two /usr slots in this order: A as
# built (the version in its labels), then B empty, each of usr 3 GiB, usr-verity 256 MiB and
# usr-verity-sig 16 KiB (sizes in 512-byte sectors). The root comes after them, at first boot.
raw=$out/torngat_$version.raw
sfdisk -J "$raw" | jq -r '.partitiontable.partitions[] | "\(.type) \(.start) \(.size) \(.uuid) \(.name)"' \
  >"$extra/parts"
mapfile -t parts <"$extra/parts"
[ "${#parts[@]}" = 7 ] || die "layout 1: the image has ${#parts[@]} partitions, not the ESP and two /usr slots of three"
usr=8484680C-9521-48C6-9C11-B0720656F69E verity=77FF5F63-E7B6-4633-ACF4-1565B864C0E6
sig=E7BB33FB-06CF-4E81-8273-E543B413E2E2
read -r type _ size _ <<<"${parts[0]}"
[ "$type $size" = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B 1048576" ] ||
  die "layout 1: partition 1 is '$type', $size sectors, not the ESP of 512 MiB"
want=("$usr 6291456 torngat_$version" "$verity 524288 torngat_${version}_verity" "$sig 32 torngat_${version}_verity_sig"
  "$usr 6291456 _empty" "$verity 524288 _empty" "$sig 32 _empty")
for i in 0 1 2 3 4 5; do
  read -r type start size uuid label <<<"${parts[i + 1]}"
  [ "$type $size $label" = "${want[i]}" ] || die "layout 1: partition $((i + 2)) is '$type $size $label', not '${want[i]}'"
  ((i >= 3)) || a_start[i]=$start a_size[i]=$size a_uuid[i]=${uuid,,}
done
# The UKI finds its /usr by the two halves of usrhash= (systemd-veritysetup-generator).
as_uuid() { echo "${1:0:8}-${1:8:4}-${1:12:4}-${1:16:4}-${1:20:12}"; }
[ "${a_uuid[0]} ${a_uuid[1]}" = "$(as_uuid "${usrhash:0:32}") $(as_uuid "${usrhash:32:32}")" ] ||
  die "the /usr partitions are not the ones the UKI's usrhash= names"
# The slot cannot grow on an installed node: keep room for the next versions.
read -r blocks bsize < <(dump.erofs -s --offset=$((a_start[0] * 512)) "$raw" |
  awk -F: '/^Filesystem blocks:/ { b = $2 } /^Filesystem blocksize:/ { s = $2 } END { print b + 0, s + 0 }')
((blocks * bsize > 0 && blocks * bsize * 4 <= a_size[0] * 512 * 3)) ||
  die "/usr takes $((blocks * bsize)) bytes, more than 75% of its slot ($((a_size[0] * 512)) bytes)"
# What an update writes into the other slot: these partitions, and the UKI on the ESP.
types=(usr-x86-64 usr-x86-64-verity usr-x86-64-verity-sig)
for i in 0 1 2; do
  f=$out/torngat_$version.${types[i]}.${a_uuid[i]//-/}.raw
  [ "$(stat -c %s "$f" 2>/dev/null)" = $((a_size[i] * 512)) ] &&
    cmp -s -n $((a_size[i] * 512)) -i 0:$((a_start[i] * 512)) "$f" "$raw" ||
    die "${f##*/} is missing or not partition $((i + 2)) of the image"
done
# The exported file is the one on the ESP, under the same name (the one an update gives it).
[ "${#ukis[@]}" = 1 ] && [ "${ukis[0]##*/}" = "torngat_$version.efi" ] &&
  cmp -s "$out/torngat_$version.efi" "${ukis[0]}" ||
  die "$out/torngat_$version.efi is missing, or is not the UKI on the ESP, or that is not named torngat_$version.efi"
# What is in /usr and the initrd: the watchdog, Yama's scope, no units that update by themselves, and the test
# switch in a --dev image only (check-usr.sh). /usr is read from the bundle's copy of slot A, the same
# bytes as above; of the UKI's initrd only what check-usr.sh reads is extracted.
fsck.erofs -d0 --extract="$extra.usr" --no-preserve "$out/torngat_$version.usr-x86-64.${a_uuid[0]//-/}.raw" ||
  die "cannot extract /usr"
# The one UKI's initrd, as the loop above read it for check-initrd, which read only its first archive
# (mkosi's, with the masks): check-initrd again on all its archives as one, so that no later archive
# replaces a mask or adds the programs by the names and paths check-initrd knows (extract-initrd.py
# refuses a path under a link). Code of another name in a later archive is not caught.
"$here/extract-initrd.py" "$extra/initrd.check" "$extra.initrd/tree" "$extra/initrd.all" \
  'usr/lib/systemd/system.conf.d/*' 'usr/lib/modules/*/kernel/drivers/watchdog/*' 'usr/lib/sysctl.d/*' \
  usr/lib/systemd/system/systemd-sysctl.service usr/lib/systemd/systemd-sysctl ||
  die "cannot extract the initrd of ${ukis[0]##*/}"
"$here/tools/check-initrd" "$extra/initrd.all" || die "${ukis[0]##*/}: its initrd could merge extensions"
"$here/check-usr.sh" "$mode" "$extra.usr" "$extra.initrd/tree"
echo "build.sh: $raw"
