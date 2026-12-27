#!/usr/bin/env bash
# Takes the files that another job of the release workflow made, or stops the release.
#
#   scripts/release/take-files.sh DIR LIST
#
# DIR (dist/binaries, dist/formulas, dist/pages or dist/image) is a downloaded artifact, named as the job that made
# it. LIST is that job's output files (file_list in lib.sh). DIR must hold exactly those files with those
# digests: a job of the run may be able to replace the artifact of another. No file is run here. What
# this does and does not protect from: docs/SECURITY-NOTES.md, "release workflow".
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
[ $# = 2 ] || die "usage: take-files.sh DIR LIST"
job=${1##*/}
got=$(file_list "$job" "$1")
[ "$got" = "$2" ] || die "$1 is not what the job $job made: '$got', not '$2'"
[ "$job" != formulas ] || formula_program "$1/torngat-formulas" ||
  die "torngat-formulas is not a static x86_64 Linux program"
echo "take-files.sh: $got" >&2
