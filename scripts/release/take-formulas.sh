#!/usr/bin/env bash
# The image jobs of the release workflow, before anything is signed: takes the formula program that the
# job formulas made, or stops the release.
#
#   FORMULAS_SHA256=DIGEST scripts/release/take-formulas.sh DIR
#
# DIR must hold one file, torngat-formulas, with the digest that the job formulas gave as its output, a
# static x86_64 Linux program. It is never run here, and readelf reads it only once its digest is right. What
# this does and does not protect from: docs/SECURITY-NOTES.md, "release workflow".
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
[ $# = 1 ] || die "usage: take-formulas.sh DIR"
f=$1/torngat-formulas want=${FORMULAS_SHA256:-}
[[ $want =~ ^[0-9a-f]{64}$ ]] || die "FORMULAS_SHA256 is not the digest of the job formulas: '$want'"
[ "$(cd "$1" && find . -mindepth 1 -printf '%y %P\n')" = "f torngat-formulas" ] ||
  die "$1 must hold the one file torngat-formulas"
got=$(sha256sum <"$f" | cut -d' ' -f1)
[ "$got" = "$want" ] || die "torngat-formulas is not what the job formulas made: sha256 $got, not $want"
formula_program "$f" || die "torngat-formulas is not a static x86_64 Linux program"
echo "take-formulas.sh: torngat-formulas, sha256 $got" >&2
