#!/usr/bin/env bash
# Every check of formulas/ but for the known vulnerabilities of its modules: what
# .github/workflows/formulas.yml runs, and scripts/ci-local.sh when Go is there. Fetches no Go module:
# all are in formulas/vendor/. Needs the Go version that formulas/go.mod names, a C compiler (the race
# detector) and cargo (what is compared with the API's side).
#   scripts/formulas-check.sh [--vendored]
# --vendored compares formulas/vendor/ with the modules themselves, which it fetches (go.sum has their
# hashes), and does nothing else.
# TORNGAT_FUZZ is how many inputs each fuzz test runs (default 100000, about 20 s).
set -euo pipefail
cd "$(dirname "$0")/.."
top=$PWD
# Nothing of the machine's own settings, and no other toolchain.
export GOENV=off GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0
unset GOPROXY GOSUMDB GOPRIVATE GONOPROXY GONOSUMDB GOINSECURE
want=go$(sed -n 's/^go //p' formulas/go.mod)
have=$(go env GOVERSION)
[ "$have" = "$want" ] || { echo "formulas-check: go.mod names $want, and this is $have" >&2; exit 1; }
# Nothing in the place of a module (go.sum has no hash of that), and no folder left out of `./...`.
modules=$(go mod edit -json formulas/go.mod)
for field in Replace Ignore; do
  grep -q "\"$field\": null" <<<"$modules" ||
    { echo "formulas-check: formulas/go.mod may have no such line: $field" >&2; exit 1; }
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [ "${1:-}" = --vendored ]; then
  cp -r formulas "$tmp/formulas"
  rm -r "$tmp/formulas/vendor"
  (cd "$tmp/formulas" && GOFLAGS=-mod=mod go mod vendor && GOFLAGS=-mod=mod go mod verify)
  diff -r formulas/vendor "$tmp/formulas/vendor"
  cmp formulas/go.mod "$tmp/formulas/go.mod"
  cmp formulas/go.sum "$tmp/formulas/go.sum"
  echo "formulas-check: vendor/ is what go.sum names"
  exit
fi

export GOPROXY=off GOFLAGS=-mod=vendor
bash scripts/test-formulas-licences.sh >/dev/null
python3 -I scripts/formulas-licences.py formulas deny.toml
cd formulas
unformatted=$(find . -name vendor -prune -o -name '*.go' -exec gofmt -l {} +)
[ -z "$unformatted" ] || { echo "formulas-check: not formatted: $unformatted" >&2; exit 1; }
go vet ./...
TORNGAT_FORMULAS=100000 go test -count=1 ./...
CGO_ENABLED=1 go test -count=1 -race ./internal/serve ./internal/wire
# A count and not a time: at the end of a time Go can take its own deadline for a failure ("context
# deadline exceeded", a race in internal/fuzz). An input that finds something new is not made shorter.
fuzz() { go test "$1" -run '^$' -fuzz "^$2\$" -fuzztime "${TORNGAT_FUZZ:-100000}x" -fuzzminimizetime 1x; }
fuzz ./internal/formula FuzzFormula
fuzz ./internal/formula FuzzCondition
fuzz ./internal/serve FuzzFrame

# The same program from two places, static.
build() { (cd "$1" && go build -trimpath -buildvcs=false -ldflags=-s -o "$2" ./cmd/torngat-formulas); }
build . "$tmp/one"
cp -r . "$tmp/other"
GOCACHE="$tmp/cache" build "$tmp/other" "$tmp/two"
cmp "$tmp/one" "$tmp/two"
headers=$(readelf -lW "$tmp/one")
if grep -E 'INTERP|DYNAMIC' <<<"$headers" >&2; then
  echo "formulas-check: the program is not static" >&2
  exit 1
fi

# Against the API's side.
cd "$top"
cargo build --quiet --locked -p torngat-api -p torngat-formula-client --example scan --example program
target=${CARGO_TARGET_DIR:-$top/target}/debug/examples
(cd formulas && go run ./internal/scancheck "$target/scan" 200000)
"$target/program" "$tmp/one" formulas/internal/formula/testdata
# Through the API itself.
cargo build --quiet --locked -p torngat-apiserver --features test-util --example limits
"$target/limits" "$tmp/one"
cargo build --quiet --locked -p torngat-apiserver --features test-util --example conditions
"$target/conditions" "$tmp/one"
echo "formulas-check: all checks passed"
