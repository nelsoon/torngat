#!/usr/bin/env bash
# The formulas job of the release workflow: the formula program (#561), which the image job signs as a
# part of the platform extension.
#
#   scripts/release/build-formulas.sh OUT
#
# OUT/torngat-formulas, and nothing else in OUT: static, from formulas/vendor as committed, with exactly
# the Go of formulas/go.mod. Nothing is fetched. Who builds the same commit with that Go gets the same
# bytes, and so the digest that is printed (scripts/formulas-check.sh builds twice and compares).
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
[ $# = 1 ] || die "usage: build-formulas.sh OUT"
mkdir -p "$1"
out=$(cd "$1" && pwd)
# go env -w can set any of these in a file; GOENV=off leaves that file out.
export GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOFLAGS=-mod=vendor CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
cd "$repo/formulas"
want=$(sed -n 's/^go //p' go.mod) got=$(go env GOVERSION)
[ "$got" = "go$want" ] || die "this is $got, not the go$want of formulas/go.mod"
go build -trimpath -buildvcs=false -ldflags=-s -o "$out/torngat-formulas" ./cmd/torngat-formulas
formula_program "$out/torngat-formulas" || die "the formula program is not a static x86_64 Linux program"
give_files formulas "$out"
