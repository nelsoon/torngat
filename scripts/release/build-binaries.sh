#!/usr/bin/env bash
# The binaries job of the release workflow, in the Debian 13 container (scripts/release/debian.env):
#
#   scripts/release/build-binaries.sh OUT
#
# OUT/torngat_<version>_x86_64-linux-musl: the CLI, static (musl), for any x86_64 Linux; refused if
# it is not static. OUT/torngatd: the node daemon, built against Debian 13's libraries for the image
# (image/README.md). Both from Cargo.lock as committed (--locked).
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
[ $# = 1 ] || die "usage: build-binaries.sh OUT"
out=$1
version=$(workspace_version)
musl=x86_64-unknown-linux-musl
# static FILE: no program interpreter and no shared library needed.
static() {
  local headers
  headers=$(LC_ALL=C readelf -ldW "$1") || return 1
  ! grep -qE 'Requesting program interpreter|\(NEEDED\)' <<<"$headers"
}
cd "$repo"
# AWS-LC (aws-lc-sys, the crypto of rustls) built from its source in Cargo.lock, never a system
# install its build script would otherwise look for (OPENSSL_DIR, pkg-config): =0 turns that
# search off and makes an AWS_LC_SYS_SYSTEM_DIR an error. The per-target forms take precedence
# over this one, so they are cleared.
export AWS_LC_SYS_USE_SYSTEM=0
unset AWS_LC_SYS_USE_SYSTEM_x86_64_unknown_linux_gnu AWS_LC_SYS_USE_SYSTEM_x86_64_unknown_linux_musl
cargo build --release --locked -p torngatd
# The C and assembly in the CLI's dependencies (AWS-LC through aws-lc-sys, for rustls; ring, for
# rcgen) with Debian's musl-gcc (package musl-tools), named here rather than left to cc-rs's search
# of PATH.
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --locked -p torngat-cli --target "$musl"
cli=target/$musl/release/torngat
static "$cli" || die "$cli is not a static executable"
mkdir -p "$out"
install -m 0755 target/release/torngatd "$out/torngatd"
install -m 0755 "$cli" "$out/torngat_${version}_x86_64-linux-musl"
