#!/usr/bin/env bash
# No release binary holds the crates that write the API's schemas (#562): the features `schema` of
# torngat-api and `describe` of torngat-apiserver are for tests and tools. Asks
# cargo what each binary of scripts/release/build-binaries.sh is built from, with the features and
# the target it is built with there. Needs the crates of Cargo.lock on the machine (it
# downloads none): run it after a build.
# Usage: scripts/test-no-schemas.sh
set -euo pipefail
cd "$(dirname "$0")/.."
schema_crates='^(schemars|schemars_derive|dyn-clone|ref-cast|ref-cast-impl|serde_derive_internals) '
fails=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1" >&2; fails=1; }

# check NAME yes|no PACKAGE-ARGS...: whether a crate of the schemas is among what the package is
# built from (what only runs in the build too).
check() {
  local name=$1 want=$2 tree found=no
  shift 2
  if ! tree=$(cargo tree --locked --offline -e normal,build --prefix none "$@"); then
    bad "$name: cargo tree failed"
    return
  fi
  if ! grep -q '^torngat-api ' <<<"$tree"; then
    bad "$name: cargo tree does not name torngat-api"
    return
  fi
  if grep -qE "$schema_crates" <<<"$tree"; then found=yes; fi
  if [ "$found" = "$want" ]; then ok "$name"; else bad "$name: found: $found"; fi
}

check "torngatd has no crate of the schemas" no -p torngatd
check "the CLI has no crate of the schemas" no -p torngat-cli --target x86_64-unknown-linux-musl
check "with the feature, they are found" yes -p torngat-api --features schema
check "with the API server's feature, torngatd has them" yes -p torngatd --features torngat-apiserver/describe

# The first two are what a release builds: another package or a feature there is checked here too.
released=$(grep -oE 'cargo build .*' scripts/release/build-binaries.sh)
expected='cargo build --release --locked -p torngatd
cargo build --release --locked -p torngat-cli --target "$musl"'
if [ "$released" = "$expected" ]; then
  ok "these are the builds of a release"
else
  bad "scripts/release/build-binaries.sh builds something else than is checked here"
fi
exit "$fails"
